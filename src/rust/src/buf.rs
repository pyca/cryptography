// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use std::slice;

use pyo3::types::{PyAnyMethods, PyBytesMethods};

#[cfg(not(Py_3_11))]
use crate::types;

// Common error message generation
fn generate_non_convertible_buffer_error_msg(
    pyobj: &pyo3::Borrowed<'_, '_, pyo3::PyAny>,
) -> String {
    if pyobj.is_instance_of::<pyo3::types::PyString>() {
        format!(
            "Cannot convert \"{}\" instance to a buffer.\nDid you mean to pass a bytestring instead?",
            pyobj.get_type()
        )
    } else {
        format!(
            "Cannot convert \"{}\" instance to a buffer.",
            pyobj.get_type()
        )
    }
}

// Fast path for `bytes`: it's immutable, so holding a reference to it keeps
// its contents valid and unchanged without acquiring a buffer. Acquiring and
// releasing one is a significant part of the cost of calls with small
// inputs. Subclasses take the slow path, since they can override
// `__buffer__`. (Not `cast_exact`: on a mismatch it builds an error object,
// a cost every other buffer type would pay.)
//
// It's called from `_extract_buffer_length`, which callers already reach
// through a function call, rather than from `CffiBuf::extract`: making that
// bigger stops LLVM from inlining it into its callers, which costs every
// argument. It doesn't apply to mutable buffers, so `CffiMutBuf` still
// rejects `bytes`.
fn exact_bytes_contents(pyobj: &pyo3::Borrowed<'_, '_, pyo3::PyAny>) -> Option<(usize, usize)> {
    if !pyobj.is_exact_instance_of::<pyo3::types::PyBytes>() {
        return None;
    }
    // SAFETY: the type was checked just above.
    let b = unsafe { pyobj.cast_unchecked::<pyo3::types::PyBytes>() };
    let data = b.as_bytes();
    Some((data.as_ptr() as usize, data.len()))
}

#[cfg(Py_3_11)]
fn _extract_buffer_length(
    pyobj: &pyo3::Borrowed<'_, '_, pyo3::PyAny>,
    mutable: bool,
) -> pyo3::PyResult<(Option<pyo3::buffer::PyBuffer<u8>>, usize, usize)> {
    if !mutable {
        if let Some((ptr, len)) = exact_bytes_contents(pyobj) {
            return Ok((None, ptr, len));
        }
    }
    let buf = pyo3::buffer::PyBuffer::<u8>::get(pyobj).map_err(|_| {
        let errmsg = generate_non_convertible_buffer_error_msg(pyobj);
        pyo3::exceptions::PyTypeError::new_err(errmsg)
    })?;
    if mutable && buf.readonly() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "Buffer is not writable.",
        ));
    };
    if !buf.is_c_contiguous() {
        return Err(pyo3::exceptions::PyBufferError::new_err(
            "Buffer is not contiguous.",
        ));
    }
    let ptr = buf.buf_ptr() as usize;
    let len = buf.len_bytes();
    Ok((Some(buf), ptr, len))
}

#[cfg(not(Py_3_11))]
fn _extract_buffer_length<'p>(
    pyobj: &pyo3::Borrowed<'_, 'p, pyo3::PyAny>,
    mutable: bool,
) -> pyo3::PyResult<(pyo3::Bound<'p, pyo3::PyAny>, usize, usize)> {
    let py = pyobj.py();
    if !mutable {
        if let Some((ptr, len)) = exact_bytes_contents(pyobj) {
            return Ok((py.None().into_bound(py), ptr, len));
        }
    }
    let bufobj = if mutable {
        let kwargs = [(pyo3::intern!(py, "require_writable"), true)];
        let kwargs = pyo3::types::IntoPyDict::into_py_dict(kwargs, py)?;
        types::FFI_FROM_BUFFER
            .get(py)?
            .call((pyobj,), Some(&kwargs))
    } else {
        types::FFI_FROM_BUFFER.get(py)?.call1((pyobj,))
    }
    .map_err(|_| {
        let errmsg = generate_non_convertible_buffer_error_msg(pyobj);
        pyo3::exceptions::PyTypeError::new_err(errmsg)
    })?;
    let ptrval = types::FFI_CAST
        .get(py)?
        .call1((pyo3::intern!(py, "uintptr_t"), bufobj.clone()))?
        .call_method0(pyo3::intern!(py, "__int__"))?;
    // This is a separate statement, rather than the end of the chain above,
    // because Rust 1.100+ coverage doesn't map an argument-less method call
    // on a chain continuation line, leaving only its (untaken) `?` branch.
    let ptrval = ptrval.extract::<usize>()?;
    let len = bufobj.len()?;
    Ok((bufobj, ptrval, len))
}

// Contains no GIL-bound references, so it is sound to use while the GIL
// is released, as long as it's kept alive.
pub(crate) struct CffiBuf<'p> {
    pyobj: pyo3::Py<pyo3::PyAny>,
    #[cfg(not(Py_3_11))]
    _bufobj: pyo3::Py<pyo3::PyAny>,
    #[cfg(Py_3_11)]
    _bufobj: Option<pyo3::buffer::PyBuffer<u8>>,
    buf: &'p [u8],
}

impl<'a> CffiBuf<'a> {
    pub(crate) fn from_bytes(py: pyo3::Python<'a>, buf: &'a [u8]) -> Self {
        CffiBuf {
            pyobj: py.None(),
            #[cfg(Py_3_11)]
            _bufobj: None,
            #[cfg(not(Py_3_11))]
            _bufobj: py.None(),
            buf,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.buf
    }

    pub(crate) fn into_pyobj(self, py: pyo3::Python<'a>) -> pyo3::Bound<'a, pyo3::PyAny> {
        self.pyobj.into_bound(py)
    }
}

impl<'p> pyo3::conversion::FromPyObject<'_, 'p> for CffiBuf<'p> {
    type Error = pyo3::PyErr;

    fn extract(pyobj: pyo3::Borrowed<'_, 'p, pyo3::PyAny>) -> pyo3::PyResult<Self> {
        let (bufobj, ptrval, len) = _extract_buffer_length(&pyobj, false)?;
        let buf = if len == 0 {
            &[]
        } else {
            // SAFETY: _extract_buffer_length ensures that `ptrval` and `len`
            // describe either the contents of a `bytes` object or a buffer
            // (and we ensure we meet slice's requirements for 0-length slices
            // above). The returned `CffiBuf` keeps pyobj alive, and with it
            // this memory, and `as_bytes` only lends the slice out while the
            // `CffiBuf` is borrowed. Since `bytes` is immutable, that's all it
            // needs. But! For any other object, there is no actual guarantee
            // against concurrent mutation. See
            // https://alexgaynor.net/2022/oct/23/buffers-on-the-edge/
            // for details. This is the same as our cffi status quo ante, so
            // we're doing an unsound thing and living with it.
            unsafe { slice::from_raw_parts(ptrval as *const u8, len) }
        };
        Ok(CffiBuf {
            pyobj: pyobj.to_owned().unbind(),
            #[cfg(Py_3_11)]
            _bufobj: bufobj,
            #[cfg(not(Py_3_11))]
            _bufobj: bufobj.unbind(),
            buf,
        })
    }
}

pub(crate) struct CffiMutBuf<'p> {
    _pyobj: pyo3::Bound<'p, pyo3::PyAny>,
    #[cfg(not(Py_3_11))]
    _bufobj: pyo3::Bound<'p, pyo3::PyAny>,
    #[cfg(Py_3_11)]
    _bufobj: Option<pyo3::buffer::PyBuffer<u8>>,
    buf: &'p mut [u8],
}

impl<'a> CffiMutBuf<'a> {
    pub(crate) fn from_bytes(py: pyo3::Python<'a>, buf: &'a mut [u8]) -> Self {
        CffiMutBuf {
            _pyobj: py.None().into_bound(py),
            #[cfg(Py_3_11)]
            _bufobj: None,
            #[cfg(not(Py_3_11))]
            _bufobj: py.None().into_bound(py),
            buf,
        }
    }

    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.buf
    }

    /// Returns the Python object that owns the buffer, so the caller can
    /// retain it beyond this call (for example, to zero it later).
    pub(crate) fn into_pyobj(self) -> pyo3::Py<pyo3::PyAny> {
        self._pyobj.unbind()
    }
}

impl<'p> pyo3::conversion::FromPyObject<'_, 'p> for CffiMutBuf<'p> {
    type Error = pyo3::PyErr;

    fn extract(pyobj: pyo3::Borrowed<'_, 'p, pyo3::PyAny>) -> pyo3::PyResult<Self> {
        let (bufobj, ptrval, len) = _extract_buffer_length(&pyobj, true)?;
        let buf = if len == 0 {
            &mut []
        } else {
            // SAFETY: _extract_buffer_length ensures that we have a valid ptr
            // and length (and we ensure we meet slice's requirements for
            // 0-length slices above), we're keeping pyobj alive which ensures
            // the buffer is valid. But! There is no actually guarantee
            // against concurrent mutation. See
            // https://alexgaynor.net/2022/oct/23/buffers-on-the-edge/
            // for details. This is the same as our cffi status quo ante, so
            // we're doing an unsound thing and living with it.
            unsafe { slice::from_raw_parts_mut(ptrval as *mut u8, len) }
        };
        Ok(CffiMutBuf {
            _pyobj: pyobj.to_owned(),
            _bufobj: bufobj,
            buf,
        })
    }
}

/// Returns an error if `data` and `buf` share any bytes of memory. The
/// `*_into` methods require their input and output buffers to be disjoint:
/// with overlapping buffers, output can be written over input that hasn't
/// been read yet, silently producing incorrect results.
pub(crate) fn check_no_overlap(data: &[u8], buf: &[u8]) -> pyo3::PyResult<()> {
    if data.is_empty() || buf.is_empty() {
        return Ok(());
    }
    let data_start = data.as_ptr() as usize;
    let data_end = data_start + data.len();
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len();
    if data_start < buf_end && buf_start < data_end {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "data and buf must not overlap",
        ));
    }
    Ok(())
}
