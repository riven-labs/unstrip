//! Which Go program an input is read as: the file itself, a program carried
//! inside it, a memory image, or a module in a minidump.

use super::{
    embedded, embedded_images, mapped, minidump, parse_file, BaseSource, GoBinary, Source,
};
use crate::error::Error;
use crate::Result;

/// Which image [`GoBinary::load`] reads. The default reads the one the input
/// holds; see there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Select {
    /// 0 reads the file itself. N reads the Nth Go program
    /// [`embedded_images`] lists, or in a minidump the Nth module that holds
    /// a Go program.
    pub image: Option<usize>,
    /// The file offset of the header of a Go program inside the file.
    pub offset: Option<usize>,
    /// The input is memory in its mapped layout, its first byte mapped at this
    /// address. In a minidump, the module (or the memory) at this address.
    pub base: Option<u64>,
}

pub(super) fn load(bytes: Vec<u8>, select: &Select) -> Result<GoBinary> {
    if minidump::is_minidump(&bytes) {
        return minidump::load(&bytes, select);
    }
    match *select {
        Select {
            base: Some(_),
            image: Some(_),
            ..
        }
        | Select {
            base: Some(_),
            offset: Some(_),
            ..
        } => Err(Error::Image(
            "--base reads the whole input as one memory image, so it takes no --image or \
             --offset (those pick from a minidump or a file that carries programs)"
                .to_string(),
        )),
        Select {
            image: Some(_),
            offset: Some(_),
            ..
        } => Err(Error::Image(
            "--image and --offset both pick an image; give one".to_string(),
        )),
        Select {
            base: Some(base), ..
        } => mapped::parse(bytes, Some(base), None),
        Select { image: Some(0), .. }
        | Select {
            offset: Some(0), ..
        } => GoBinary::parse(bytes),
        Select {
            offset: Some(offset),
            ..
        } => embedded::parse_at(&bytes, offset),
        Select { image: Some(n), .. } => {
            let images = embedded_images(&bytes);
            match images.get(n - 1) {
                Some(image) => embedded::parse_at(&bytes, image.offset),
                None => Err(Error::Image(format!(
                    "--image {n}: the file carries {} Go program{} with its own header",
                    images.len(),
                    if images.len() == 1 { "" } else { "s" }
                ))),
            }
        }
        Select { .. } => any(bytes),
    }
}

/// The image the input holds, with nothing selected.
fn any(bytes: Vec<u8>) -> Result<GoBinary> {
    // Read as a file, a PE in its mapped layout finds its pclntab by scanning
    // and then reads every section from the wrong offset.
    // Only a moduledata that points at the pclntab under a page-aligned base
    // confirms the layout; anything less reads the bytes as a file.
    let bytes = match mapped::pe_looks_mapped(&bytes) {
        true => match mapped::parse_keep(bytes, None, None) {
            Ok(bin) if from_moduledata(&bin) => return Ok(bin),
            Ok(bin) => bin.bytes,
            Err((_, bytes)) => bytes,
        },
        false => bytes,
    };
    let (err, bytes) = match parse_file(bytes) {
        Ok(bin) => return Ok(bin),
        Err(failed) => failed,
    };
    let images = embedded_images(&bytes);
    match images.len() {
        0 => {}
        1 => return embedded::parse_at(&bytes, images[0].offset),
        _ => return Err(Error::SeveralGoImages { images }),
    }
    // No container and no program inside: memory whose headers were wiped
    // reads when a moduledata points at a pclntab. Anything less keeps the
    // container error, which says more about an arbitrary file.
    if matches!(err, Error::UnknownContainer | Error::Goblin(_)) {
        if let Ok(bin) = mapped::parse(bytes, None, None) {
            return Ok(bin);
        }
    }
    Err(err)
}

fn from_moduledata(bin: &GoBinary) -> bool {
    matches!(&bin.source, Source::Mapped(mapped) if mapped.base_from == BaseSource::ModuleData)
}
