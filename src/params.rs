//! OSSL_PARAM arrays that OpenSSL lends to a callback.

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::marker::PhantomData;

use crate::ffi::{self, OSSL_PARAM};

/// An END-terminated OSSL_PARAM array lent for reading (set_ctx_params).
#[derive(Clone, Copy)]
pub(crate) struct Params<'a>(*const OSSL_PARAM, PhantomData<&'a OSSL_PARAM>);

impl<'a> Params<'a> {
    /// None if `p` is null.
    ///
    /// # Safety
    /// `p` must be null or an END-terminated OSSL_PARAM array whose entries are
    /// valid; the array and its data stay valid and unchanged for `'a`.
    pub(crate) unsafe fn from_raw(p: *const OSSL_PARAM) -> Option<Self> {
        (!p.is_null()).then_some(Params(p, PhantomData))
    }

    pub(crate) fn find(self, key: &CStr) -> Option<Param<'a>> {
        let p = unsafe { ffi::OSSL_PARAM_locate_const(self.0, key.as_ptr()) };
        (!p.is_null()).then_some(Param(p, PhantomData))
    }
}

/// One entry of a [`Params`].
#[derive(Clone, Copy)]
pub(crate) struct Param<'a>(*const OSSL_PARAM, PhantomData<&'a OSSL_PARAM>);

impl Param<'_> {
    pub(crate) fn data_type(self) -> c_uint {
        // SAFETY: built only by Params::find, on an array Params::from_raw vouched for.
        unsafe { (*self.0).data_type }
    }

    /// The value as an int; None if OpenSSL cannot convert it.
    pub(crate) fn get_int(self) -> Option<c_int> {
        let mut v: c_int = 0;
        (unsafe { ffi::OSSL_PARAM_get_int(self.0, &mut v) } != 0).then_some(v)
    }

    /// Copy a UTF8 string value into `buf` and return it as `&str`. None if
    /// OpenSSL cannot copy it (not a UTF8 string, or too long for `buf`) or it
    /// is not valid UTF-8.
    pub(crate) fn get_utf8<'b>(self, buf: &'b mut [u8; 64]) -> Option<&'b str> {
        let mut bptr = buf.as_mut_ptr() as *mut c_char;
        // SAFETY: max_len is buf.len(), so OpenSSL writes at most that many bytes
        // into buf, and fails if the string and its NUL do not fit. *val is buf,
        // not NULL, so OpenSSL allocates nothing.
        if unsafe { ffi::OSSL_PARAM_get_utf8_string(self.0, &mut bptr, buf.len()) } == 0 {
            return None;
        }
        let buf: &'b [u8; 64] = buf;
        CStr::from_bytes_until_nul(buf).ok()?.to_str().ok()
    }
}

/// An END-terminated OSSL_PARAM array lent for writing (get_params).
pub(crate) struct ParamsMut<'a>(*mut OSSL_PARAM, PhantomData<&'a mut OSSL_PARAM>);

impl<'a> ParamsMut<'a> {
    /// None if `p` is null.
    ///
    /// # Safety
    /// `p` must be null or an END-terminated OSSL_PARAM array whose entries are
    /// valid and writable; the array and its data stay valid for `'a`, and
    /// nothing else may use them during `'a`.
    pub(crate) unsafe fn from_raw(p: *mut OSSL_PARAM) -> Option<Self> {
        (!p.is_null()).then_some(ParamsMut(p, PhantomData))
    }

    /// The entry named `key`, if any. It borrows `self`, so entries are
    /// written one at a time.
    pub(crate) fn find(&mut self, key: &CStr) -> Option<ParamMut<'_>> {
        let p = unsafe { ffi::OSSL_PARAM_locate(self.0, key.as_ptr()) };
        (!p.is_null()).then_some(ParamMut(p, PhantomData))
    }
}

/// One entry of a [`ParamsMut`]. The setters return false on failure.
pub(crate) struct ParamMut<'a>(*mut OSSL_PARAM, PhantomData<&'a mut OSSL_PARAM>);

impl ParamMut<'_> {
    pub(crate) fn data_type(&self) -> c_uint {
        // SAFETY: built only by ParamsMut::find, on an array ParamsMut::from_raw vouched for.
        unsafe { (*self.0).data_type }
    }

    pub(crate) fn set_int(&mut self, v: c_int) -> bool {
        unsafe { ffi::OSSL_PARAM_set_int(self.0, v) != 0 }
    }

    pub(crate) fn set_size_t(&mut self, v: usize) -> bool {
        unsafe { ffi::OSSL_PARAM_set_size_t(self.0, v) != 0 }
    }

    /// Sets the string: copied into the entry's buffer, or only its size is
    /// recorded if the entry has no buffer.
    pub(crate) fn set_utf8(&mut self, v: &CStr) -> bool {
        unsafe { ffi::OSSL_PARAM_set_utf8_string(self.0, v.as_ptr()) != 0 }
    }

    /// Stores a pointer to the string in the entry, so it must be 'static.
    pub(crate) fn set_utf8_ptr(&mut self, v: &'static CStr) -> bool {
        unsafe { ffi::OSSL_PARAM_set_utf8_ptr(self.0, v.as_ptr()) != 0 }
    }

    /// Sets the bytes: copied into the entry's buffer, or only their size is
    /// recorded if the entry has no buffer.
    pub(crate) fn set_octet(&mut self, v: &[u8]) -> bool {
        unsafe {
            ffi::OSSL_PARAM_set_octet_string(self.0, v.as_ptr() as *const c_void, v.len()) != 0
        }
    }
}
