use serde::Serialize;

use crate::error::Error;
use crate::gobin::GoBinary;
use crate::moduledata::ModuleData;
use crate::types;
use crate::Result;

/// A recovered (interface, concrete type) pairing from `runtime.itablinks`,
/// optionally with the method-by-method dispatch table populated.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Itab {
    pub addr: u64,
    pub interface_name: String,
    pub concrete_name: String,
    pub hash: u32,
    /// True if any method slot is zero, meaning the concrete type does not
    /// implement the interface. The Go runtime uses this as a "negative
    /// cache", rare but legitimate.
    pub incomplete: bool,
    /// Per-slot dispatch: (interface method name, concrete method pointer).
    /// Empty when method resolution failed; populated when the interface's
    /// method list was decoded successfully.
    pub methods: Vec<ItabMethod>,
    /// Canonical stdlib interface name when `interface_name` matches one
    /// of the well-known stdlib interfaces (see `stdlib::STDLIB_INTERFACES`).
    /// `None` for user-defined interfaces. JSON consumers can filter on
    /// this field without re-parsing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdlib_interface: Option<&'static str>,
    /// Byte offset of the first method pointer, `fun[0]`, from `addr`: on
    /// 64-bit 24 from Go 1.10 and 32 on Go 1.7 to 1.9 (see
    /// [`ModuleData::itab_fun_offset`]). Slot `i` is `addr + fun_offset + i *
    /// pointer size`.
    #[serde(skip)]
    pub fun_offset: u64,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct ItabMethod {
    pub interface_method: String,
    pub concrete_fn: u64,
    /// True when the slot holds `runtime.unreachableMethod`: the linker
    /// found no call that could reach the method through an interface and
    /// dropped it (Go 1.16 and later). `concrete_fn` is then that runtime
    /// function, which throws, not a method of the concrete type.
    pub pruned: bool,
}

/// Read a `ps`-byte pointer at `off` in the binary's endianness.
fn rd_ptr(buf: &[u8], off: usize, ps: usize, le: bool) -> Option<u64> {
    let b = buf.get(off..off + ps)?;
    Some(match (ps, le) {
        (8, true) => u64::from_le_bytes(b.try_into().ok()?),
        (8, false) => u64::from_be_bytes(b.try_into().ok()?),
        (_, true) => u32::from_le_bytes(b.try_into().ok()?) as u64,
        (_, false) => u32::from_be_bytes(b.try_into().ok()?) as u64,
    })
}

/// Read a u32 at `off` in the binary's endianness.
fn rd_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

/// The `_type` (rtype) header: four uintptr fields (size, ptrdata, equal,
/// gcdata) plus the 4-byte hash, 4 flag bytes, and the str/ptrToThis offsets.
fn type_header_size(ps: usize) -> usize {
    4 * ps + 16
}

/// Byte offset of the `str` nameOff field inside the `_type` header.
fn type_str_offset(ps: usize) -> usize {
    4 * ps + 8
}

pub fn recover_all(bin: &GoBinary, md: &ModuleData) -> Result<Vec<Itab>> {
    // `itablinks`, or from Go 1.27 the itabs walked in place
    // ([`ModuleData::itab_addrs`]).
    let addrs = md.itab_addrs(bin)?;
    let fun_off = md.itab_fun_offset(bin);
    let unreachable_method = crate::pclntab::Pclntab::parse(bin)
        .and_then(|p| p.functions())
        .ok()
        .and_then(|fs| {
            fs.into_iter()
                .find(|f| f.name == "runtime.unreachableMethod")
        })
        .map(|f| f.address);
    let mut out = Vec::with_capacity(addrs.len());
    for itab_addr in addrs {
        match parse_itab(bin, md, itab_addr, fun_off, unreachable_method) {
            Ok(it) => out.push(it),
            Err(_) => continue,
        }
    }
    Ok(out)
}

fn parse_itab(
    bin: &GoBinary,
    md: &ModuleData,
    addr: u64,
    fun_off: u64,
    unreachable_method: Option<u64>,
) -> Result<Itab> {
    let ps = bin.pointer_size();
    let le = bin.little_endian;
    // itab header: inter *interfacetype, _type *_type, hash uint32, then (up
    // to Go 1.22) a 4-byte pad before the fun[] array. Where fun starts is
    // `fun_off` ([`ModuleData::itab_fun_offset`]).
    let header_size = fun_off as usize;
    let buf = bin
        .read_at_addr(addr, header_size)
        .ok_or_else(|| Error::ItabRecovery(format!("itab at 0x{addr:x} unmapped")))?;

    let inter_ptr = rd_ptr(buf, 0, ps, le).unwrap_or(0);
    let type_ptr = rd_ptr(buf, ps, ps, le).unwrap_or(0);
    // Go 1.7 to 1.9 hold `link` at 2*ps (and 1.7, 1.8 no hash at all). The
    // itab hash is a copy of the concrete type's, so read it from there.
    let hash = if fun_off == 3 * ps as u64 + 8 {
        bin.read_at_addr(type_ptr, 2 * ps + 4)
            .and_then(|t| rd_u32(t, 2 * ps, le))
            .unwrap_or(0)
    } else {
        rd_u32(buf, 2 * ps, le).unwrap_or(0)
    };

    let interface_name =
        read_type_name(bin, md, inter_ptr).unwrap_or_else(|_| format!("iface@0x{inter_ptr:x}"));
    let concrete_name =
        read_type_name(bin, md, type_ptr).unwrap_or_else(|_| format!("type@0x{type_ptr:x}"));

    // Try to read the interface's method list to learn how long the fun array
    // is and what each slot maps to. Failure here is non-fatal, we still
    // return the basic pairing.
    let methods = read_interface_method_names(bin, md, inter_ptr).unwrap_or_default();

    // The fun[] array begins right after the itab header. Each entry is a
    // function pointer. A zero entry marks an incomplete itab.
    let mut populated_methods = Vec::new();
    let mut incomplete = false;
    let fun_base = addr + fun_off;
    // Go 1.7 to 1.9 (the only itabs with `fun` at 3*ps+8) leave every slot
    // zero in the file: `additab` fills them at start-up from the concrete
    // type's method table, matching each interface method by name and type.
    // Do the same, or every itab of those releases reads as incomplete.
    let runtime_filled = if fun_off == 3 * ps as u64 + 8 {
        types::parse_type(bin, md, type_ptr)
            .and_then(|t| crate::funcsig::methods_for_type(bin, md, &t))
            .ok()
    } else {
        None
    };
    for (i, (name, typ)) in methods.iter().enumerate() {
        let slot_addr = fun_base + (i as u64) * ps as u64;
        let mut concrete_fn = match bin.read_at_addr(slot_addr, ps) {
            Some(b) => rd_ptr(b, 0, ps, le).unwrap_or(0),
            None => break,
        };
        if concrete_fn == 0 {
            if let Some(table) = &runtime_filled {
                concrete_fn = table
                    .iter()
                    .find(|m| m.name == *name && m.mtyp_addr == *typ)
                    .map_or(0, |m| m.ifn_pc);
            }
        }
        if concrete_fn == 0 {
            incomplete = true;
        }
        populated_methods.push(ItabMethod {
            interface_method: name.clone(),
            concrete_fn,
            pruned: concrete_fn != 0 && Some(concrete_fn) == unreachable_method,
        });
    }

    // If we couldn't enumerate methods (interface decode failed), still
    // check the first slot as a degraded "incomplete" signal. Not on Go 1.7 to
    // 1.9, whose slots are zero in every itab.
    if populated_methods.is_empty() && fun_off != 3 * ps as u64 + 8 {
        if let Some(b) = bin.read_at_addr(fun_base, ps) {
            if rd_ptr(b, 0, ps, le).unwrap_or(0) == 0 {
                incomplete = true;
            }
        }
    }

    let stdlib_interface = crate::stdlib::STDLIB_INTERFACES
        .iter()
        .find(|s| **s == interface_name)
        .copied();

    Ok(Itab {
        addr,
        interface_name,
        concrete_name,
        hash,
        incomplete,
        methods: populated_methods,
        stdlib_interface,
        fun_offset: fun_off,
    })
}

/// Read the interface's method-name list directly from its InterfaceType.
/// Used to know the `fun[]` array length on the itab.
///
/// Rejects interface addresses outside `[md.types, md.etypes)` before
/// dereferencing. Without that gate, an attacker-controlled `inter` pointer
/// in a hostile itab could make us read a `methods_len` from arbitrary
/// memory and then walk an N-sized array off that.
fn read_interface_method_names(
    bin: &GoBinary,
    md: &ModuleData,
    inter_addr: u64,
) -> Result<Vec<(String, u64)>> {
    if inter_addr < md.types || inter_addr >= md.etypes {
        return Err(Error::ItabRecovery(format!(
            "interface ptr 0x{inter_addr:x} not in types region [0x{:x}, 0x{:x})",
            md.types, md.etypes
        )));
    }
    let ps = bin.pointer_size();
    let le = bin.little_endian;
    let extra = inter_addr + type_header_size(ps) as u64;
    // PkgPath Name (one pointer) then Methods slice header (data, len, cap).
    let buf = bin
        .read_at_addr(extra, 4 * ps)
        .ok_or_else(|| Error::ItabRecovery(format!("interface extra at 0x{extra:x} unmapped")))?;
    let methods_data = rd_ptr(buf, ps, ps, le).unwrap_or(0);
    let methods_len = rd_ptr(buf, 2 * ps, ps, le).unwrap_or(0);
    if methods_len == 0 || methods_len > 256 {
        return Ok(Vec::new());
    }
    // An imethod is two 4-byte offsets (name, typ), the same on every arch.
    let arr = bin
        .read_at_addr(methods_data, methods_len as usize * 8)
        .ok_or_else(|| {
            Error::ItabRecovery(format!("imethod array at 0x{methods_data:x} unmapped"))
        })?;
    let mut out = Vec::with_capacity(methods_len as usize);
    for chunk in arr.chunks_exact(8) {
        let name_off = rd_u32(chunk, 0, le).unwrap_or(0) as i32;
        let name_addr = md.types.wrapping_add(name_off as i64 as u64);
        let name = types::read_name_public(bin, md, name_addr).unwrap_or_else(|_| "?".into());
        let typ_off = rd_u32(chunk, 4, le).unwrap_or(0) as i32;
        out.push((name, md.types.wrapping_add(typ_off as i64 as u64)));
    }
    Ok(out)
}

fn read_type_name(bin: &GoBinary, md: &ModuleData, type_addr: u64) -> Result<String> {
    let ps = bin.pointer_size();
    let le = bin.little_endian;
    let buf = bin
        .read_at_addr(type_addr, type_header_size(ps))
        .ok_or_else(|| Error::ItabRecovery(format!("type header at 0x{type_addr:x} unmapped")))?;
    let str_off = rd_u32(buf, type_str_offset(ps), le).unwrap_or(0) as i32;
    let name_addr = md.types.wrapping_add(str_off as i64 as u64);
    let mut name = types::read_name_public(bin, md, name_addr)
        .map_err(|e| Error::ItabRecovery(e.to_string()))?;
    // TFlagExtraStar: `T`'s name is stored as `*T` (shared with `*T`'s
    // string) and the flag says to drop the star, as type recovery does.
    // The flag byte follows size, ptrdata and the 4-byte hash.
    let tflag = buf.get(2 * ps + 4).copied().unwrap_or(0);
    if tflag & types::TFLAG_EXTRA_STAR != 0 && name.starts_with('*') {
        name.remove(0);
    }
    Ok(name)
}
