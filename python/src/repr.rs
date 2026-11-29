//! `__repr__` for the data classes: `Function(name='main.main', entry=0x47e2a0,
//! ...)`, with addresses in hex and strings quoted the way Python quotes them.

use std::fmt::Write;

use pyo3::prelude::*;
use pyo3::types::PyString;

pub(crate) trait Repr {
    fn repr(&self, py: Python<'_>, out: &mut String);
}

/// Writes `name(field=value, ...)`. A raw identifier (`r#type`) is labelled
/// without its `r#`.
pub(crate) fn write_fields(
    py: Python<'_>,
    out: &mut String,
    name: &str,
    fields: &[(&str, &dyn Repr)],
) {
    out.push_str(name);
    out.push('(');
    for (idx, (label, value)) in fields.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(label.trim_start_matches("r#"));
        out.push('=');
        value.repr(py, out);
    }
    out.push(')');
}

/// Implements [`Repr`] for a data class from the fields it lists, in order.
macro_rules! impl_repr {
    ($name:ident { $($field:ident),* $(,)? }) => {
        impl $crate::repr::Repr for $name {
            fn repr(&self, py: ::pyo3::Python<'_>, out: &mut String) {
                $crate::repr::write_fields(
                    py,
                    out,
                    stringify!($name),
                    &[$((stringify!($field), &self.$field as &dyn $crate::repr::Repr)),*],
                );
            }
        }

        impl $name {
            pub(crate) fn repr_string(&self, py: ::pyo3::Python<'_>) -> String {
                let mut out = String::new();
                $crate::repr::Repr::repr(self, py, &mut out);
                out
            }
        }
    };
}
pub(crate) use impl_repr;

/// Addresses and offsets read best in hex. Sizes and counts are `usize`.
impl Repr for u64 {
    fn repr(&self, _py: Python<'_>, out: &mut String) {
        let _ = write!(out, "{self:#x}");
    }
}

impl Repr for u32 {
    fn repr(&self, _py: Python<'_>, out: &mut String) {
        let _ = write!(out, "{self}");
    }
}

impl Repr for usize {
    fn repr(&self, _py: Python<'_>, out: &mut String) {
        let _ = write!(out, "{self}");
    }
}

impl Repr for f64 {
    fn repr(&self, _py: Python<'_>, out: &mut String) {
        // Debug is the shortest text that reads back to the same value, as
        // Python's float repr is.
        let _ = write!(out, "{self:?}");
    }
}

impl Repr for bool {
    fn repr(&self, _py: Python<'_>, out: &mut String) {
        out.push_str(if *self { "True" } else { "False" });
    }
}

impl Repr for String {
    fn repr(&self, py: Python<'_>, out: &mut String) {
        self.as_str().repr(py, out);
    }
}

impl Repr for &str {
    fn repr(&self, py: Python<'_>, out: &mut String) {
        match PyString::new(py, self).repr() {
            Ok(quoted) => out.push_str(&quoted.to_string_lossy()),
            Err(_) => {
                let _ = write!(out, "{self:?}");
            }
        }
    }
}

impl<T: Repr> Repr for Option<T> {
    fn repr(&self, py: Python<'_>, out: &mut String) {
        match self {
            Some(value) => value.repr(py, out),
            None => out.push_str("None"),
        }
    }
}

impl<T: Repr> Repr for Vec<T> {
    fn repr(&self, py: Python<'_>, out: &mut String) {
        out.push('[');
        for (idx, value) in self.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            value.repr(py, out);
        }
        out.push(']');
    }
}

/// Key and value pairs show as the dict their getter returns.
impl<V: Repr> Repr for Vec<(String, V)> {
    fn repr(&self, py: Python<'_>, out: &mut String) {
        out.push('{');
        for (idx, (key, value)) in self.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            key.repr(py, out);
            out.push_str(": ");
            value.repr(py, out);
        }
        out.push('}');
    }
}
