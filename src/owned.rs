//! Owning wrappers for libcrypto objects, and `pkey_from_der`.

use std::ffi::{CStr, c_char, c_int};

use crate::common::cstr_to_str;
use crate::ffi::{self, BIO, EVP_MD, EVP_MD_CTX, EVP_PKEY, OSSL_PARAM};
use tracing::debug;

/// Owned EVP_PKEY handle, freed on drop.
pub struct PKey(*mut EVP_PKEY);

impl PKey {
    /// Take ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or an EVP_PKEY the caller owns, and nothing else may free it.
    pub unsafe fn from_raw(p: *mut EVP_PKEY) -> Self {
        PKey(p)
    }
    /// EVP_PKEY_get_bits; 0 for a null key.
    pub(crate) fn bits(&self) -> c_int {
        if self.0.is_null() {
            return 0;
        }
        unsafe { ffi::EVP_PKEY_get_bits(self.0) }
    }
    /// EVP_PKEY_is_a; false for a null key.
    pub(crate) fn is_a(&self, name: &CStr) -> bool {
        !self.0.is_null() && unsafe { ffi::EVP_PKEY_is_a(self.0, name.as_ptr()) } != 0
    }
    /// A UTF8 string parameter of the key (e.g. "group"), copied into `buf`;
    /// None if the key has none or it does not fit or is not UTF-8.
    pub(crate) fn utf8_param<'b>(&self, name: &CStr, buf: &'b mut [u8; 64]) -> Option<&'b str> {
        if self.0.is_null() {
            return None;
        }
        let mut out_sz: usize = 0;
        let ok = unsafe {
            ffi::EVP_PKEY_get_utf8_string_param(
                self.0,
                name.as_ptr(),
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut out_sz,
            )
        };
        if ok == 0 {
            return None;
        }
        let buf: &'b [u8; 64] = buf;
        std::str::from_utf8(buf.get(..out_sz)?).ok()
    }
    /// The public key as an OSSL_PARAM array (EVP_PKEY_todata), owned by the
    /// caller; None on failure.
    pub(crate) fn todata_public(&self) -> Option<OwnedParams> {
        if self.0.is_null() {
            return None;
        }
        let mut params: *mut OSSL_PARAM = std::ptr::null_mut();
        let ok = unsafe { ffi::EVP_PKEY_todata(self.0, ffi::EVP_PKEY_PUBLIC_KEY, &mut params) };
        // SAFETY: params is null or the array EVP_PKEY_todata returned for us
        // to free with OSSL_PARAM_free (EVP_PKEY_todata(3)); nothing else frees it.
        let params = unsafe { OwnedParams::from_raw(params) };
        (ok != 0 && !params.as_ptr().is_null()).then_some(params)
    }
    /// EVP_PKEY_print_public to `bio` with `indent`; false on failure.
    pub(crate) fn print_public(&self, bio: &Bio, indent: c_int) -> bool {
        if self.0.is_null() || bio.as_ptr().is_null() {
            return false;
        }
        unsafe {
            ffi::EVP_PKEY_print_public(bio.as_ptr(), self.0, indent, std::ptr::null_mut()) == 1
        }
    }
}

impl Drop for PKey {
    fn drop(&mut self) {
        // SAFETY: self.0 is null or owned by this wrapper (per from_raw) and
        // freed only here. EVP_PKEY_new(3): "If key is NULL, nothing is done."
        unsafe { ffi::EVP_PKEY_free(self.0) }
    }
}

/// Owned provider-side BIO (from `BIO_new_from_core_bio`), freed on drop.
/// Shared by the encoder and both decoder stages.
pub struct Bio(*mut BIO);

impl Bio {
    /// Take ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or a BIO the caller owns, and nothing else may free it.
    pub unsafe fn from_raw(p: *mut BIO) -> Self {
        Bio(p)
    }
    pub fn as_ptr(&self) -> *mut BIO {
        self.0
    }
}

impl Drop for Bio {
    fn drop(&mut self) {
        // SAFETY: self.0 is null or owned by this wrapper (per from_raw) and
        // freed only here. BIO_new(3): "If a is NULL nothing is done."
        unsafe { ffi::BIO_free(self.0) };
    }
}

/// Owned buffer from OPENSSL_malloc, freed on drop. Tolerates null.
pub struct OpensslBuf<T>(*mut T);

impl<T> OpensslBuf<T> {
    /// Take ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or a buffer from OPENSSL_malloc that the caller owns, and
    /// nothing else may free it.
    pub unsafe fn from_raw(p: *mut T) -> Self {
        OpensslBuf(p)
    }
    pub fn as_ptr(&self) -> *mut T {
        self.0
    }
}

impl<T> Drop for OpensslBuf<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is owned by this wrapper (per from_raw) and freed
            // only here. PEM_read(3): the buffers "should be freed by the caller
            // via OPENSSL_free()". OPENSSL_free calls CRYPTO_free.
            unsafe { ffi::CRYPTO_free(self.0 as *mut std::ffi::c_void, c"kmssigner".as_ptr(), 0) }
        }
    }
}

/// Owned OSSL_PARAM array allocated by libcrypto (`EVP_PKEY_todata`), freed
/// on drop via `OSSL_PARAM_free`. Tolerates null.
pub struct OwnedParams(*mut OSSL_PARAM);

impl OwnedParams {
    /// Take ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or an OSSL_PARAM array the caller owns (freed with
    /// OSSL_PARAM_free), and nothing else may free it.
    pub unsafe fn from_raw(p: *mut OSSL_PARAM) -> Self {
        OwnedParams(p)
    }
    pub fn as_ptr(&self) -> *mut OSSL_PARAM {
        self.0
    }
}

impl Drop for OwnedParams {
    fn drop(&mut self) {
        // SAFETY: self.0 is null or owned by this wrapper (per from_raw) and
        // freed only here. OSSL_PARAM_dup(3): "If the argument to OSSL_PARAM_free()
        // is NULL, nothing is done."
        unsafe { ffi::OSSL_PARAM_free(self.0) }
    }
}

/// Owned EVP_MD (from EVP_MD_fetch), freed on drop. Null means "no digest".
pub(crate) struct OwnedMd(*mut EVP_MD);

impl OwnedMd {
    /// No digest yet (null pointer); dropping it frees nothing.
    pub(crate) const fn null() -> Self {
        OwnedMd(std::ptr::null_mut())
    }
    /// Take ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or an EVP_MD the caller owns (one reference from
    /// EVP_MD_fetch), and nothing else may free it.
    pub(crate) unsafe fn from_raw(p: *mut EVP_MD) -> Self {
        OwnedMd(p)
    }
    pub(crate) fn as_ptr(&self) -> *mut EVP_MD {
        self.0
    }
    pub(crate) fn is_null(&self) -> bool {
        self.0.is_null()
    }
    /// The digest's name ("" if none); it borrows `self`, which owns the EVP_MD.
    pub(crate) fn name(&self) -> &str {
        if self.0.is_null() {
            return "";
        }
        // SAFETY: openssl-threads(7): a get0 "returns a pointer but the attribute
        // ownership remains with the object", so the &str borrows self.
        unsafe { cstr_to_str(ffi::EVP_MD_get0_name(self.0)) }
    }
    /// EVP_MD_get_size; 0 if no digest.
    pub(crate) fn size(&self) -> c_int {
        if self.0.is_null() {
            return 0;
        }
        unsafe { ffi::EVP_MD_get_size(self.0) }
    }
    /// EVP_MD_is_a; false if no digest.
    pub(crate) fn is_a(&self, name: &CStr) -> bool {
        !self.0.is_null() && unsafe { ffi::EVP_MD_is_a(self.0, name.as_ptr()) } != 0
    }
}

impl Drop for OwnedMd {
    fn drop(&mut self) {
        // SAFETY: self.0 is null or owned by this wrapper (per from_raw) and
        // freed only here. EVP_DigestInit(3): "If the argument is NULL, nothing is done."
        unsafe { ffi::EVP_MD_free(self.0) }
    }
}

/// Owned EVP_MD_CTX, freed on drop. Null means "no running hash". The hash
/// methods only touch the context after a successful init, so they never
/// depend on how OpenSSL treats an uninitialised one.
pub(crate) struct OwnedMdCtx {
    ctx: *mut EVP_MD_CTX,
    ready: bool,
}

impl OwnedMdCtx {
    /// Allocate a fresh `EVP_MD_CTX`, taken over by the wrapper (freed once on
    /// drop). Returns the "unset" (null) state on allocation failure.
    pub(crate) fn new() -> Self {
        OwnedMdCtx {
            ctx: unsafe { ffi::EVP_MD_CTX_new() },
            ready: false,
        }
    }
    pub(crate) fn is_null(&self) -> bool {
        self.ctx.is_null()
    }
    /// EVP_DigestInit_ex with `md`; false if either is missing or init fails.
    pub(crate) fn init(&mut self, md: &OwnedMd) -> bool {
        if self.ctx.is_null() || md.is_null() {
            return false;
        }
        self.ready =
            unsafe { ffi::EVP_DigestInit_ex(self.ctx, md.as_ptr(), std::ptr::null_mut()) } != 0;
        self.ready
    }
    /// One XOF digest of `data` with `md` and one octet-string init parameter
    /// (`key` = `value`), written to all of `out`. `value` is borrowed for the
    /// whole digest and the context is left unready, so nothing can use the
    /// parameter later. On failure, returns the step that failed.
    pub(crate) fn xof_with_octet(
        &mut self,
        md: &OwnedMd,
        key: &CStr,
        value: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), &'static str> {
        self.ready = false;
        if self.ctx.is_null() || md.is_null() {
            return Err("DigestInit");
        }
        let params = [
            ffi::param_construct_octet_string(
                key.as_ptr(),
                value.as_ptr() as *mut std::ffi::c_void,
                value.len(),
            ),
            OSSL_PARAM::END,
        ];
        if unsafe { ffi::EVP_DigestInit_ex2(self.ctx, md.as_ptr(), params.as_ptr()) } == 0 {
            return Err("DigestInit");
        }
        if !data.is_empty()
            && unsafe {
                ffi::EVP_DigestUpdate(
                    self.ctx,
                    data.as_ptr() as *const std::ffi::c_void,
                    data.len(),
                )
            } == 0
        {
            return Err("DigestUpdate");
        }
        if unsafe { ffi::EVP_DigestFinalXOF(self.ctx, out.as_mut_ptr(), out.len()) } == 0 {
            return Err("DigestFinalXOF");
        }
        Ok(())
    }
    /// EVP_DigestUpdate; false if not initialised or it fails.
    pub(crate) fn update(&mut self, data: &[u8]) -> bool {
        self.ready
            && unsafe {
                ffi::EVP_DigestUpdate(
                    self.ctx,
                    data.as_ptr() as *const std::ffi::c_void,
                    data.len(),
                )
            } != 0
    }
    /// Finish a copy of the running hash into `out`, leaving this context
    /// usable; the digest length, or None on failure.
    pub(crate) fn copy_final(&self, out: &mut [u8; ffi::EVP_MAX_MD_SIZE]) -> Option<usize> {
        if !self.ready {
            return None;
        }
        let copy = OwnedMdCtx::new();
        if copy.ctx.is_null() {
            return None;
        }
        let mut len: std::ffi::c_uint = 0;
        // SAFETY: EVP_DigestFinal_ex(3): "at most EVP_MAX_MD_SIZE bytes will be
        // written unless the digest implementation allows changing the digest
        // size and it is set to a larger value by the application"; out is
        // EVP_MAX_MD_SIZE bytes and this wrapper sets no size.
        let ok = unsafe {
            ffi::EVP_MD_CTX_copy_ex(copy.ctx, self.ctx) != 0
                && ffi::EVP_DigestFinal_ex(copy.ctx, out.as_mut_ptr(), &mut len) != 0
        };
        (ok && len as usize <= out.len()).then_some(len as usize)
    }
}

impl Drop for OwnedMdCtx {
    fn drop(&mut self) {
        // SAFETY: self.ctx is null or owned by this wrapper (per new) and
        // freed only here. EVP_DigestInit(3): "If the argument is NULL, nothing is done."
        unsafe { ffi::EVP_MD_CTX_free(self.ctx) }
    }
}

/// Parse a SubjectPublicKeyInfo DER blob into an EVP_PKEY using the explicit
/// decoder API. The provider context supplies the library context, so the
/// decode resolves against the providers the application actually loaded.
/// Takes `&KmsProvCtx` so the libctx it owns is alive for the whole call.
pub fn pkey_from_der(der: &[u8], provctx: &crate::ctx::KmsProvCtx) -> Option<PKey> {
    // OSSL_DECODER_from_data casts the length to int; a larger length wraps
    // to a negative value and BIO_new_mem_buf then calls strlen.
    if std::ffi::c_int::try_from(der.len()).is_err() {
        debug!("pkey_from_der: DER longer than INT_MAX");
        return None;
    }
    let libctx = provctx.libctx();
    let mut pkey: *mut EVP_PKEY = std::ptr::null_mut();
    // Input cursor and remaining length; OSSL_DECODER_from_data advances both.
    let mut p = der.as_ptr();
    let mut len = der.len();

    unsafe {
        let dctx = ffi::OSSL_DECODER_CTX_new_for_pkey(
            &mut pkey,
            c"DER".as_ptr(),                  // input_type
            c"SubjectPublicKeyInfo".as_ptr(), // input_struct
            std::ptr::null(),                 // NULL for any key
            ffi::EVP_PKEY_PUBLIC_KEY,
            libctx,
            std::ptr::null(),
        );
        if dctx.is_null() {
            debug!("pkey_from_der: OSSL_DECODER_CTX_new_for_pkey returned null");
            return None;
        }
        // runs the decoding process DER (p) -> EVP_PKEY (pkey)
        let ok = ffi::OSSL_DECODER_from_data(dctx, &mut p, &mut len);
        ffi::OSSL_DECODER_CTX_free(dctx);
        if ok == 0 {
            debug!("pkey_from_der: OSSL_DECODER_from_data failed to decode SPKI");
            ffi::EVP_PKEY_free(pkey);
            return None;
        }
        if pkey.is_null() {
            debug!("pkey_from_der: decode succeeded but produced a null EVP_PKEY");
            return None;
        }
        // SAFETY: OSSL_DECODER_CTX_new_for_pkey(3): pkey "will be set to the newly
        // created EVP_PKEY on successful decoding"; nothing else frees it.
        Some(PKey::from_raw(pkey))
    }
}
