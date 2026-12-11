//! Signature operations - shared context and core KMS signing logic.

pub mod ec;
pub mod ed25519;
pub mod mldsa;
pub mod rsa;

use std::ffi::{CStr, CString, c_char, c_int, c_uchar, c_void};
use std::mem::MaybeUninit;

use crate::common::{
    KMS_RAW_MESSAGE_MAX, KeyAlg, KmsDigest, KmsKeyType, cstr_to_str, kms_digest_match, raise,
    raise_error,
};
pub(crate) use crate::common::{OwnedMd, OwnedMdCtx};
use crate::ctx::{KmsKey, KmsProvCtx};
use crate::ffi::{
    self, OSSL_ALGORITHM, OSSL_PARAM, PROV_R_FAILED_TO_SIGN,
    PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE, PROV_R_INVALID_DIGEST, PROV_R_INVALID_INPUT_LENGTH,
    PROV_R_INVALID_KEY, PROV_R_INVALID_MGF1_MD, PROV_R_INVALID_SALT_LENGTH, PROV_R_INVALID_STATE,
    PROV_R_OUTPUT_BUFFER_TOO_SMALL,
};
use crate::kms::KmsClient;
use crate::params::{Params, ParamsMut};
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use std::sync::Arc;
use tracing::{debug, error};

/// RSA/EC digest: `md` alone on the SIGN path (precomputed digest), plus the
/// running `mdctx` on the DigestSign path.
pub(crate) struct Digest {
    pub(crate) md: OwnedMd, // never null
    pub(crate) mdctx: Option<OwnedMdCtx>,
}

#[derive(Default)]
pub(crate) struct RsaState {
    pub(crate) digest: Option<Digest>,
    pub(crate) pss: bool,                   // false = PKCS#1 v1.5
    pub(crate) mgf1_mdname: Option<String>, // PSS: MGF1 digest name
    pub(crate) pss_saltlen: Option<c_int>,  // PSS: salt length as requested
}

pub(crate) enum AlgState {
    Rsa(RsaState),
    Ec { digest: Option<Digest> },
    Ed25519,
    MlDsa { mu: bool },
}

pub struct KmsSigCtx {
    pub propq: Option<CString>,
    kms_key: Option<Arc<KmsKey>>,
    provctx: Arc<KmsProvCtx>,
    pub(crate) alg: AlgState,
}

impl KmsSigCtx {
    pub(crate) fn provctx(&self) -> &KmsProvCtx {
        &self.provctx
    }

    /// # Safety
    /// A non-null `vctx` must be the live pointer from `sig_newctx`. The caller
    /// picks 'a: the reference must not outlive the callback, and nothing may
    /// change or free the context while it is in use.
    pub(crate) unsafe fn from_vctx<'a>(vctx: *mut c_void) -> Option<&'a KmsSigCtx> {
        unsafe { (vctx as *const KmsSigCtx).as_ref() }
    }

    /// # Safety
    /// A non-null `vctx` must be the live pointer from `sig_newctx`. The caller
    /// picks 'a: the `&mut` must not outlive the callback, and nothing else may
    /// access the context while the `&mut` is in use.
    pub(crate) unsafe fn from_vctx_mut<'a>(vctx: *mut c_void) -> Option<&'a mut KmsSigCtx> {
        unsafe { (vctx as *mut KmsSigCtx).as_mut() }
    }

    pub fn key(&self) -> Option<&KmsKey> {
        self.kms_key.as_deref()
    }
    /// The RSA/EC digest, if one is set.
    pub(crate) fn digest(&self) -> Option<&Digest> {
        match &self.alg {
            AlgState::Rsa(r) => r.digest.as_ref(),
            AlgState::Ec { digest } => digest.as_ref(),
            AlgState::Ed25519 | AlgState::MlDsa { .. } => None,
        }
    }
    /// Where the RSA/EC digest is stored; None for Ed25519 and ML-DSA.
    fn digest_slot(&mut self) -> Option<&mut Option<Digest>> {
        match &mut self.alg {
            AlgState::Rsa(r) => Some(&mut r.digest),
            AlgState::Ec { digest } => Some(digest),
            AlgState::Ed25519 | AlgState::MlDsa { .. } => None,
        }
    }
    /// The running digest context (DigestSign path), if any.
    fn mdctx_mut(&mut self) -> Option<&mut OwnedMdCtx> {
        self.digest_slot()?.as_mut()?.mdctx.as_mut()
    }
    pub(crate) fn rsa(&self) -> Option<&RsaState> {
        match &self.alg {
            AlgState::Rsa(r) => Some(r),
            _ => None,
        }
    }
    pub(crate) fn rsa_mut(&mut self) -> Option<&mut RsaState> {
        match &mut self.alg {
            AlgState::Rsa(r) => Some(r),
            _ => None,
        }
    }
    /// RSA with PSS padding.
    pub(crate) fn uses_pss(&self) -> bool {
        self.rsa().is_some_and(|r| r.pss)
    }
}

/// What each signature algorithm adds to the shared callbacks below. The
/// methods are safe: the callbacks pass them references, not raw pointers.
pub(crate) trait SigAlg: Sized {
    /// Name in log lines and error messages, e.g. "EC" in "EC sign init: ...".
    const NAME: &'static str;
    const KEY_TYPE: KmsKeyType;
    /// END-terminated.
    const GETTABLE: &'static [OSSL_PARAM];
    /// END-terminated.
    const SETTABLE: &'static [OSSL_PARAM];
    /// False if set_params/get_params never read the context (Ed25519).
    const USES_CTX: bool = true;

    /// Starting state of a new context.
    fn new_state() -> AlgState;

    /// Apply set_ctx_params. `ctx` is None if OpenSSL passed a null context,
    /// and always when `USES_CTX` is false.
    fn set_params(ctx: Option<&mut KmsSigCtx>, params: Option<Params<'_>>) -> c_int;

    /// Answer get_ctx_params. `ctx` is None if OpenSSL passed a null context,
    /// and always when `USES_CTX` is false.
    fn get_params(ctx: Option<&KmsSigCtx>, params: ParamsMut<'_>) -> c_int;

    /// Sign init after `sig_bind_key` stored the key: apply `params`.
    fn after_bind(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
        Self::set_params(Some(ctx), params)
    }

    /// Check the digest name passed to digest_sign_init ("" if OpenSSL passed
    /// none) and set up the running digest.
    fn digest_init(ctx: &mut KmsSigCtx, mdname: &str) -> c_int;

    /// digest_sign_init once the context is known. `key` is None if OpenSSL
    /// passed no key (it keeps the bound one). RSA and ECDSA: bind the key,
    /// apply params, then set up the digest.
    fn digest_sign_init(
        ctx: &mut KmsSigCtx,
        mdname: &str,
        key: Option<Arc<KmsKey>>,
        params: Option<Params<'_>>,
    ) -> c_int {
        if !has_key::<Self>(ctx, key.as_ref()) || init_key::<Self>(ctx, key, params) == 0 {
            return 0;
        }
        Self::digest_init(ctx, mdname)
    }
}

/// Log and raise "<label> <what>: null sig context"; returns 0.
pub(crate) fn null_ctx(label: &str, what: &str) -> c_int {
    let msg = format!("{label} {what}: null sig context");
    error!("{msg}");
    raise_error(PROV_R_INVALID_STATE, &msg);
    0
}

/// digest_sign_init needs a key: the new `key` or one bound by an earlier
/// init. Raises an error and returns false if there is neither.
pub(crate) fn has_key<A: SigAlg>(ctx: &KmsSigCtx, key: Option<&Arc<KmsKey>>) -> bool {
    if key.is_some() || ctx.key().is_some() {
        return true;
    }
    let msg = format!("{} digest sign init: no key bound", A::NAME);
    error!("{msg}");
    raise_error(PROV_R_INVALID_KEY, &msg);
    false
}

/// Bind `key` and run `A::after_bind`; with no new key, keep the bound key and
/// only apply `params`.
pub(crate) fn init_key<A: SigAlg>(
    ctx: &mut KmsSigCtx,
    key: Option<Arc<KmsKey>>,
    params: Option<Params<'_>>,
) -> c_int {
    let Some(key) = key else {
        return A::set_params(Some(ctx), params);
    };
    if !sig_bind_key(ctx, key, A::KEY_TYPE) {
        return 0;
    }
    A::after_bind(ctx, params)
}

// Callbacks shared by all algorithms. Each dispatch table names them with the
// algorithm type, e.g. `sig_set_ctx_params::<Ec>`.

/// newctx: create a signature context in the starting state of `A`. Returns
/// NULL on failure.
///
/// `provctx` must be this provider's context. `propq` must be null or a
/// NUL-terminated property query string, not modified during this call.
pub(crate) unsafe extern "C" fn sig_newctx<A: SigAlg>(
    provctx: *mut c_void,
    propq: *const c_char,
) -> *mut c_void {
    let alg = A::new_state();
    debug!("signature newctx");
    let Some(prov) = (unsafe { KmsProvCtx::arc_from_raw(provctx) }) else {
        error!("signature newctx: null provctx");
        raise_error(PROV_R_INVALID_STATE, "signature newctx: null provctx");
        return std::ptr::null_mut();
    };
    let propq = if propq.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(propq) }.to_owned())
    };
    Box::into_raw(Box::new(KmsSigCtx {
        propq,
        kms_key: None,
        provctx: prov,
        alg,
    })) as *mut c_void
}

/// sign_init for the algorithms that register it (RSA and ECDSA): bind the key
/// and apply `params`.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `provkey` must be a `KmsKey` returned by this provider's
/// keymgmt load (an `Arc::into_raw` pointer) that has not been freed. `params`
/// must be null or an END-terminated OSSL_PARAM array, valid and not modified
/// during this call.
pub(crate) unsafe extern "C" fn sig_sign_init<A: SigAlg>(
    vctx: *mut c_void,
    provkey: *mut c_void,
    params: *const OSSL_PARAM,
) -> c_int {
    debug!("{} signature sign_init", A::NAME);
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx_mut(vctx) }) else {
        return null_ctx(A::NAME, "sign init");
    };
    let Some(key) = (unsafe { take_provkey(provkey) }) else {
        return 0;
    };
    init_key::<A>(ctx, Some(key), unsafe { Params::from_raw(params) })
}

/// digest_sign_init: bind the key (if given), apply `params` and check the
/// digest name; the rules are in `A::digest_sign_init`.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `mdname` (the requested digest name) must be null or a
/// NUL-terminated string, not modified during this call. `provkey` must be null
/// or a `KmsKey` returned by this provider's keymgmt load (an `Arc::into_raw`
/// pointer) that has not been freed. `params` must be null or an
/// END-terminated OSSL_PARAM array, valid and not modified during this call.
/// OpenSSL passes a null `provkey` when it re-initialises the context. It
/// passes a null `mdname` when the caller names no digest and the key has no
/// mandatory digest (Ed25519 and ML-DSA here), or when a re-initialisation
/// follows an init that had no digest.
pub(crate) unsafe extern "C" fn sig_digest_sign_init<A: SigAlg>(
    vctx: *mut c_void,
    mdname: *const c_char,
    provkey: *mut c_void,
    params: *const OSSL_PARAM,
) -> c_int {
    // Null gives "". The &str is used only during this call.
    let mdname = unsafe { cstr_to_str(mdname) };
    debug!("{} signature digest_sign_init: digest={mdname}", A::NAME);
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx_mut(vctx) }) else {
        return null_ctx(A::NAME, "digest sign init");
    };
    // Null gives None (keep the bound key).
    let key = unsafe { KmsKey::arc_from_keydata(provkey) };
    A::digest_sign_init(ctx, mdname, key, unsafe { Params::from_raw(params) })
}

/// set_ctx_params; the params are applied by `A::set_params`.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `params` must be null or an END-terminated OSSL_PARAM array,
/// valid and not modified during this call.
pub(crate) unsafe extern "C" fn sig_set_ctx_params<A: SigAlg>(
    vctx: *mut c_void,
    params: *const OSSL_PARAM,
) -> c_int {
    debug!("{} signature set_ctx_params", A::NAME);
    let ctx = if A::USES_CTX {
        unsafe { KmsSigCtx::from_vctx_mut(vctx) }
    } else {
        None
    };
    A::set_params(ctx, unsafe { Params::from_raw(params) })
}

/// get_ctx_params; the values are written by `A::get_params`. Returns 1 for a
/// null `params`.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `params` must be null or an END-terminated OSSL_PARAM array,
/// writable and valid for this call, that nothing else uses during it.
pub(crate) unsafe extern "C" fn sig_get_ctx_params<A: SigAlg>(
    vctx: *mut c_void,
    params: *mut OSSL_PARAM,
) -> c_int {
    debug!("{} signature get_ctx_params", A::NAME);
    let Some(params) = (unsafe { ParamsMut::from_raw(params) }) else {
        return 1;
    };
    let ctx = if A::USES_CTX {
        unsafe { KmsSigCtx::from_vctx(vctx) }
    } else {
        None
    };
    A::get_params(ctx, params)
}

/// gettable_ctx_params: the static table `A::GETTABLE`. Reads neither argument.
pub(crate) unsafe extern "C" fn sig_gettable_ctx_params<A: SigAlg>(
    _vctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OSSL_PARAM {
    A::GETTABLE.as_ptr()
}

/// settable_ctx_params: the static table `A::SETTABLE`. Reads neither argument.
pub(crate) unsafe extern "C" fn sig_settable_ctx_params<A: SigAlg>(
    _vctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OSSL_PARAM {
    A::SETTABLE.as_ptr()
}

/// Shared freectx for all signature algorithms.
///
/// `vctx` must be a pointer returned by `sig_newctx` that has not been freed
/// yet, and nothing else may use it during or after this call.
pub unsafe extern "C" fn sig_freectx(vctx: *mut c_void) {
    debug!("signature freectx");
    if !vctx.is_null() {
        // SAFETY: vctx came from Box::into_raw in sig_newctx; per the doc comment it
        // is not freed yet and not used after this call.
        unsafe { drop(Box::from_raw(vctx as *mut KmsSigCtx)) };
    }
}

/// RSA/EC digest_sign_update: hash the message chunk locally.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `data` must point to a single buffer holding the
/// `datalen`-byte data, not modified during this call.
pub unsafe extern "C" fn sig_digest_sign_update(
    vctx: *mut c_void,
    data: *const c_uchar,
    datalen: usize,
) -> c_int {
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx_mut(vctx) }) else {
        error!("digest sign update: null sig context");
        raise_error(PROV_R_INVALID_STATE, "digest sign update: null sig context");
        return 0;
    };
    let Some(mdctx) = ctx.mdctx_mut() else {
        error!("digest sign update: null digest context");
        raise_error(
            PROV_R_INVALID_STATE,
            "digest sign update: null digest context",
        );
        return 0;
    };
    // from_raw_parts needs a non-null pointer even for length 0.
    let data: &[u8] = if datalen == 0 {
        &[]
    } else if data.is_null() {
        error!("digest sign update: null data with non-zero len");
        raise(PROV_R_INVALID_INPUT_LENGTH);
        return 0;
    } else {
        unsafe { std::slice::from_raw_parts(data, datalen) }
    };
    mdctx.update(data) as c_int
}

/// Take a reference to the key behind a callback's `provkey`. Raises an error
/// and returns `None` if it is null.
///
/// # Safety
/// `provkey` must be null or a `KmsKey` returned by this provider's keymgmt
/// load (an `Arc::into_raw` pointer) that has not been freed.
unsafe fn take_provkey(provkey: *mut c_void) -> Option<Arc<KmsKey>> {
    let key = unsafe { KmsKey::arc_from_keydata(provkey) };
    if key.is_none() {
        error!("sign init: null provider key");
        raise_error(PROV_R_INVALID_KEY, "sign init: null provider key");
    }
    key
}

/// Check that `key` is of type `expected` and store it in `ctx.kms_key`.
/// Returns `false` on failure.
fn sig_bind_key(ctx: &mut KmsSigCtx, key: Arc<KmsKey>, expected: KmsKeyType) -> bool {
    if key.kms_key_id.is_empty() {
        error!("sign init: key has no KMS key id (ARN)");
        raise_error(PROV_R_INVALID_KEY, "sign init: key has no KMS key id (ARN)");
        return false;
    }
    if key.alg.kind() != expected {
        error!(
            "sign init: key type mismatch (key is {:?}, operation expects {expected:?})",
            key.alg.kind()
        );
        raise_error(
            PROV_R_INVALID_KEY,
            &format!(
                "sign init: key type mismatch (key is {:?}, operation expects {expected:?})",
                key.alg.kind()
            ),
        );
        return false;
    }
    ctx.kms_key = Some(key);
    true
}

// https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html#API_Sign_RequestSyntax
/// KMS Sign needs a non-empty message (minimum length 1). Raises an OpenSSL
/// error and returns false if it is empty.
fn reject_empty_message(tbslen: usize) -> bool {
    if tbslen == 0 {
        error!("AWS KMS Sign requires a non-empty message (API constraint: minimum length 1)");
        raise_error(
            PROV_R_INVALID_INPUT_LENGTH,
            "AWS KMS Sign requires a non-empty message (API constraint: minimum length 1)",
        );
        return false;
    }
    true
}

pub(crate) fn reject_oversize_raw(tbslen: usize) -> bool {
    if tbslen > KMS_RAW_MESSAGE_MAX {
        error!("message exceeds {KMS_RAW_MESSAGE_MAX} byte KMS limit");
        raise_error(
            PROV_R_INVALID_INPUT_LENGTH,
            &format!("message exceeds {KMS_RAW_MESSAGE_MAX} byte KMS limit"),
        );
        return false;
    }
    true
}

/// Algorithms that sign a whole message in one digest_sign call (Ed25519 and
/// ML-DSA). `sig_digest_sign` does the pointer work; the algorithm supplies
/// only safe code.
pub(crate) trait OneShot: SigAlg {
    /// KMS signing algorithm.
    const SPEC: SigningAlgorithmSpec;

    /// What `check` learns about the key (ML-DSA: its level).
    type Info;

    /// Check that `key` is a key of this algorithm and return what `message`
    /// needs plus the signature length. None (error already raised) if it is
    /// not.
    fn check(key: &KmsKey) -> Option<(Self::Info, usize)>;

    /// Turn the message `tbs` into the bytes and MessageType that KMS signs.
    /// None (error already raised) if it cannot be signed. The result is owned
    /// so that `tbs` is not borrowed once the output buffer is made.
    fn message(
        ctx: &KmsSigCtx,
        key: &KmsKey,
        info: &Self::Info,
        tbs: &[u8],
    ) -> Option<(Vec<u8>, MessageType)>;
}

/// One-shot digest_sign: OpenSSL passes the full message in a single call.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `siglen` must be a writable usize that nothing else accesses
/// during this call. `tbs` must point to a single buffer holding the
/// `tbslen`-byte message, not modified during this call. `sig` must be null or
/// point to a single buffer of `sigsize` bytes. provider-signature(7) says only
/// that the signature "should not exceed sigsize bytes in length". The openssl
/// CLI passes a buffer that is valid for reads and writes and does not overlap
/// `siglen`.
pub(crate) unsafe extern "C" fn sig_digest_sign<A: OneShot>(
    vctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    debug!("{} signature digest_sign ({tbslen}-byte message)", A::NAME);
    let label = A::NAME;
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx(vctx) }) else {
        return null_ctx(label, "digest sign");
    };
    let Some(key) = ctx.key() else {
        let msg = format!("{label} digest sign: no key bound");
        error!("{msg}");
        raise_error(PROV_R_INVALID_KEY, &msg);
        return 0;
    };
    let Some((info, expected)) = A::check(key) else {
        return 0;
    };

    if siglen.is_null() {
        let msg = format!("{label} digest sign: null siglen out-param");
        error!("{msg}");
        raise_error(PROV_R_INVALID_STATE, &msg);
        return 0;
    }
    // SAFETY: per the doc comment. write does not read the old value, so
    // *siglen is an initialized usize from here on.
    unsafe { siglen.write(expected) };
    if sig.is_null() {
        return 1;
    }
    if sigsize < expected {
        error!("{label} digest sign: output buffer too small: {sigsize} < expected {expected}");
        raise_error(
            PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            "output buffer too small for signature",
        );
        return 0;
    }
    // KMS Sign requires a non-empty message.
    if !reject_empty_message(tbslen) {
        return 0;
    }
    // from_raw_parts on a null pointer is UB.
    if tbs.is_null() {
        error!("{label} digest sign: null tbs with non-zero len");
        raise(PROV_R_INVALID_INPUT_LENGTH);
        return 0;
    }
    // SAFETY: per the doc comment; tbs is non-null (checked above).
    let tbs = unsafe { std::slice::from_raw_parts(tbs, tbslen) };
    let Some((msg, msg_type)) = A::message(ctx, key, &info, tbs) else {
        return 0;
    };

    // SAFETY: sig is non-null (checked above); valid and not overlapping siglen per the doc comment.
    // MaybeUninit<u8> accepts any bytes, so sig need not be initialized.
    // `msg` is owned, so no borrow of tbs is live, and sig may overlap tbs.
    let out = unsafe { std::slice::from_raw_parts_mut(sig.cast::<MaybeUninit<u8>>(), sigsize) };
    kms_sign(
        &ctx.provctx().kms,
        &key.kms_key_id,
        &msg,
        msg_type,
        A::SPEC,
        out,
        // SAFETY: per the doc comment; siglen is non-null (checked above) and
        // no other reference to *siglen is live.
        unsafe { &mut *siglen },
        A::NAME,
    )
}

/// Calls KMS Sign and writes the signature into `out`. On entry `*siglen` holds
/// the expected maximum length (used only in the error log); on success it is
/// set to the signature length.
#[allow(clippy::too_many_arguments)] // shared by sig_digest_sign and kms_sign_digest
fn kms_sign(
    kms: &KmsClient,
    key_id: &str,
    message: &[u8],
    msg_type: MessageType,
    algorithm: SigningAlgorithmSpec,
    out: &mut [MaybeUninit<u8>],
    siglen: &mut usize,
    label: &str,
) -> c_int {
    let signature = match kms.sign(key_id, message, msg_type, algorithm) {
        Ok(s) => s,
        Err(msg) => {
            error!("{label} {msg}");
            raise_error(PROV_R_FAILED_TO_SIGN, &format!("{label} {msg}"));
            return 0;
        }
    };

    let actual = signature.len();
    if actual > out.len() {
        error!(
            "{label} signature from KMS Sign response ({actual} bytes) does not fit output buffer: buffer={}, expected={}",
            out.len(),
            *siglen
        );
        raise_error(
            PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            &format!(
                "signature from KMS Sign response ({actual} bytes) does not fit the output \
                 buffer ({} bytes)",
                out.len()
            ),
        );
        return 0;
    }

    // actual <= out.len() was checked above, so every byte is written.
    for (dst, &b) in out.iter_mut().zip(&signature) {
        dst.write(b);
    }
    *siglen = actual;
    debug!("{label} signature ready: {actual} bytes");
    1
}

/// Check PSS parameter compatibility for KMS (RSA only; true for other types).
pub(crate) fn check_pss_params(ctx: &KmsSigCtx, digest_len: usize) -> bool {
    let Some(rsa) = ctx.rsa() else {
        return true;
    };
    if !rsa.pss {
        if rsa.pss_saltlen.is_some() || rsa.mgf1_mdname.is_some() {
            error!("RSA PSS options set without rsa_padding_mode:pss");
            raise_error(
                PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                "rsa_pss_saltlen / rsa_mgf1_md need rsa_padding_mode:pss",
            );
            return false;
        }
        return true;
    }
    if let Some(saltlen) = rsa.pss_saltlen.filter(|&s| s > 0)
        && saltlen as usize != digest_len
    {
        error!("RSA PSS saltlen {saltlen} != digest length {digest_len}");
        raise_error(
            PROV_R_INVALID_SALT_LENGTH,
            "KMS requires salt length = digest length",
        );
        return false;
    }
    let mgf1_ok = rsa.mgf1_mdname.as_deref().is_none_or(|mgf1| {
        [KmsDigest::Sha256, KmsDigest::Sha384, KmsDigest::Sha512]
            .into_iter()
            .any(|d| d.size() == digest_len && kms_digest_match(mgf1, d))
    });
    if !mgf1_ok {
        error!(
            "RSA PSS MGF1 digest {} != signing digest",
            rsa.mgf1_mdname.as_deref().unwrap_or_default()
        );
        raise_error(
            PROV_R_INVALID_MGF1_MD,
            "KMS requires MGF1 digest = signing digest",
        );
        return false;
    }
    debug!(
        "RSA PSS check ok: saltlen={} mgf1-digest={} digest-len={digest_len}",
        match rsa.pss_saltlen.filter(|&s| s > 0) {
            Some(s) => s.to_string(),
            None => "digest".into(),
        },
        rsa.mgf1_mdname.as_deref().unwrap_or("default"),
    );
    true
}

/// Mapping `(key_type, digest_len, use_pss) -> SigningAlgorithmSpec`.
/// Returns `None` for an unsupported digest length (RSA/EC) or a key type that
/// never takes the digest-sign path (Ed25519, ML-DSA).
fn resolve_sign_algorithm(
    key_type: KmsKeyType,
    digest_len: usize,
    use_pss: bool,
) -> Option<SigningAlgorithmSpec> {
    match key_type {
        KmsKeyType::Ec => match digest_len {
            32 => Some(SigningAlgorithmSpec::EcdsaSha256),
            48 => Some(SigningAlgorithmSpec::EcdsaSha384),
            64 => Some(SigningAlgorithmSpec::EcdsaSha512),
            _ => None,
        },
        KmsKeyType::Rsa => match (digest_len, use_pss) {
            (32, true) => Some(SigningAlgorithmSpec::RsassaPssSha256),
            (32, false) => Some(SigningAlgorithmSpec::RsassaPkcs1V15Sha256),
            (48, true) => Some(SigningAlgorithmSpec::RsassaPssSha384),
            (48, false) => Some(SigningAlgorithmSpec::RsassaPkcs1V15Sha384),
            (64, true) => Some(SigningAlgorithmSpec::RsassaPssSha512),
            (64, false) => Some(SigningAlgorithmSpec::RsassaPkcs1V15Sha512),
            _ => None,
        },
        // Ed25519 and ML-DSA never take the digest-sign path.
        _ => None,
    }
}

/// RSA/EC: pick the KMS signing algorithm from the key type and digest
/// length, then call kms_sign with MessageType DIGEST.
fn kms_sign_digest(
    kms: &KmsClient,
    key_id: &str,
    digest: &[u8],
    out: &mut [MaybeUninit<u8>],
    siglen: &mut usize,
    key_type: KmsKeyType,
    use_pss: bool,
) -> c_int {
    debug!(
        "kms_sign_digest called with key_type={key_type:?}, digest_len={}",
        digest.len()
    );

    let algorithm = match resolve_sign_algorithm(key_type, digest.len(), use_pss) {
        Some(a) => a,
        None => {
            match key_type {
                KmsKeyType::Ec | KmsKeyType::Rsa => {
                    error!("unsupported {key_type:?} digest length: {}", digest.len());
                    raise_error(
                        PROV_R_INVALID_DIGEST,
                        &format!("unsupported {key_type:?} digest length: {}", digest.len()),
                    );
                }
                other => {
                    // Ed25519 and ML-DSA never take the digest-sign path
                    error!("unsupported key type: {other:?}");
                    raise_error(
                        PROV_R_INVALID_KEY,
                        &format!("unsupported key type: {other:?}"),
                    );
                }
            }
            return 0;
        }
    };

    debug!("KMS algorithm: {}", algorithm.as_str());

    kms_sign(
        kms,
        key_id,
        digest,
        MessageType::Digest,
        algorithm,
        out,
        siglen,
        "digest-sign",
    )
}

/// RSA/EC sign of a precomputed digest (`tbs`) via KMS.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `siglen` must be a writable usize that nothing else accesses
/// during this call. `tbs` must point to a single buffer holding the
/// `tbslen`-byte digest, not modified during this call. `sig` must be null or
/// point to a single buffer of `sigsize` bytes. provider-signature(7) says only
/// that the signature "should not exceed sigsize bytes in length". The openssl
/// CLI passes a buffer that is valid for reads and writes and does not overlap
/// `siglen`.
pub unsafe extern "C" fn sign_precomputed_digest(
    vctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    debug!("signature sign (precomputed digest, {tbslen} bytes)");
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx(vctx) }) else {
        error!("sign precomputed digest: null sig context");
        raise_error(
            PROV_R_INVALID_STATE,
            "sign precomputed digest: null sig context",
        );
        return 0;
    };
    let Some(key) = ctx.key() else {
        error!("sign precomputed digest: no key bound");
        raise_error(PROV_R_INVALID_KEY, "sign precomputed digest: no key bound");
        return 0;
    };
    if siglen.is_null() {
        error!("sign precomputed digest: null siglen out-param");
        raise_error(
            PROV_R_INVALID_STATE,
            "sign precomputed digest: null siglen out-param",
        );
        return 0;
    }
    // Expected signature length: RSA exact (modulus bytes), EC per-curve DER
    // maximum.
    let expected: usize = match key.alg {
        KeyAlg::Rsa(_) | KeyAlg::Ec(_) => key.alg.max_sig_len(),
        other => {
            let other = other.kind();
            error!("sign_precomputed_digest: unsupported key type {other:?}");
            raise_error(
                PROV_R_INVALID_KEY,
                &format!("sign_precomputed_digest: unsupported key type {other:?}"),
            );
            return 0;
        }
    };

    // Maximum signature length; kms_sign replaces it with the actual length.
    // SAFETY: per the doc comment. write does not read the old value, so
    // *siglen is an initialized usize from here on.
    unsafe { siglen.write(expected) };

    // Size query (sig is NULL): the length is already written, so return
    // without calling KMS.
    if sig.is_null() {
        return 1;
    }
    if sigsize < expected {
        error!("output buffer too small: {sigsize} < expected {expected}");
        raise_error(
            PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            "output buffer too small for signature",
        );
        return 0;
    }

    if tbs.is_null() || tbslen == 0 {
        error!(
            "precomputed digest is missing or empty; expected SHA-256, SHA-384, or SHA-512 output (32, 48, or 64 bytes)"
        );
        raise_error(
            PROV_R_INVALID_INPUT_LENGTH,
            "precomputed digest is missing or empty; expected SHA-256, SHA-384, or SHA-512 \
             output (32, 48, or 64 bytes)",
        );
        return 0;
    }
    // Copy: the docs do not forbid `sig` overlapping `tbs`, so no borrow of
    // `tbs` may still be live when the `sig` slice is made.
    let tbs = unsafe { std::slice::from_raw_parts(tbs, tbslen) }.to_vec();

    // The KMS algorithm is chosen from the input length, so a configured digest
    // (e.g. `-pkeyopt digest:sha256`) must match it.
    if let Some(d) = ctx.digest() {
        let md_size = d.md.size();
        if md_size <= 0 {
            error!("digest-length check: EVP_MD_get_size returned {md_size}");
            raise(PROV_R_INVALID_DIGEST);
            return 0;
        }
        if tbslen != md_size as usize {
            error!(
                "input length {tbslen} does not match configured digest {} ({md_size} bytes)",
                d.md.name()
            );
            raise_error(
                PROV_R_INVALID_INPUT_LENGTH,
                &format!(
                    "input length {tbslen} does not match configured digest {} ({md_size} bytes)",
                    d.md.name()
                ),
            );
            return 0;
        }
    }

    // RSA PKCS#1 v1.5 with no signature digest means "sign the input as given,
    // without a DigestInfo". KMS has no such mode: a DIGEST request with
    // RSASSA_PKCS1_V1_5_SHA_* adds a DigestInfo, which would give a different
    // signature. Reject; the user sets the digest (-pkeyopt digest:sha256).
    if matches!(key.alg, KeyAlg::Rsa(_)) && !ctx.uses_pss() && ctx.digest().is_none() {
        error!("RSA PKCS#1 v1.5 sign without a digest is not supported by KMS");
        raise_error(
            PROV_R_INVALID_DIGEST,
            "RSA PKCS#1 v1.5 sign without a digest is not supported by KMS; \
             set the digest (e.g. -pkeyopt digest:sha256)",
        );
        return 0;
    }

    if !check_pss_params(ctx, tbslen) {
        return 0;
    }

    // EC: the input must be exactly the digest length KMS pairs with this
    // curve (P-256/secp256k1: 32, P-384: 48, P-521: 64). RSA is not gated:
    // all RSA sizes accept all three digests.
    if let KeyAlg::Ec(curve) = key.alg {
        let want = curve.digest().size();
        if tbslen != want {
            error!(
                "input length {tbslen} does not match the digest required for curve {} ({want} bytes)",
                curve.sec_name()
            );
            raise_error(
                PROV_R_INVALID_INPUT_LENGTH,
                &format!(
                    "input length {tbslen} does not match the digest required for curve {} \
                     ({want} bytes)",
                    curve.sec_name()
                ),
            );
            return 0;
        }
    }

    let prov = ctx.provctx();
    // SAFETY: past the size query, sig is non-null; valid and not overlapping
    // siglen per the doc comment. MaybeUninit<u8> accepts any bytes, so sig
    // need not be initialized.
    let out = unsafe { std::slice::from_raw_parts_mut(sig.cast::<MaybeUninit<u8>>(), sigsize) };
    kms_sign_digest(
        &prov.kms,
        &key.kms_key_id,
        &tbs,
        out,
        // Made here, after tbs was copied, so no borrow of tbs is live.
        unsafe { &mut *siglen },
        key.alg.kind(),
        ctx.uses_pss(),
    )
}

// Digest context helpers
//
/// Fetch an EVP_MD by name from the provider's library context. Returns
/// `OwnedMd::null()` on failure, with the error already raised. Takes
/// `&KmsProvCtx`, not a raw libctx, so the libctx is known to be alive.
pub fn fetch_digest(prov: &KmsProvCtx, mdname: &str, propq: Option<&CString>) -> OwnedMd {
    let Ok(c_mdname) = CString::new(mdname) else {
        raise(PROV_R_INVALID_DIGEST);
        return OwnedMd::null();
    };
    let md = unsafe {
        ffi::EVP_MD_fetch(
            prov.libctx(),
            c_mdname.as_ptr(),
            propq.map_or(std::ptr::null(), |p| p.as_ptr()),
        )
    };
    if md.is_null() {
        error!("Digest fetch failed for: {mdname}");
        raise_error(
            PROV_R_INVALID_DIGEST,
            &format!("failed to fetch digest: {mdname}"),
        );
        return OwnedMd::null();
    }
    debug!("Fetched digest {mdname}");
    unsafe { OwnedMd::from_raw(md) }
}

/// Set the digest to `mdname` for DigestSign: (re)build the digest context for it.
pub fn set_digest(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
    let Some(slot) = ctx.digest_slot() else {
        error!("set_digest: this algorithm takes no digest");
        raise(PROV_R_INVALID_STATE);
        return 0;
    };
    // Clean up existing state (handles re-init case).
    *slot = None;

    let md = fetch_digest(ctx.provctx(), mdname, ctx.propq.as_ref());
    if md.is_null() {
        return 0;
    }

    let mut mdctx = OwnedMdCtx::new();
    if mdctx.is_null() {
        error!("set_digest: EVP_MD_CTX allocation failed");
        raise(ffi::ERR_R_MALLOC_FAILURE);
        return 0;
    }

    if !mdctx.init(&md) {
        error!("set_digest: DigestInit failed");
        return 0;
    }

    if let Some(slot) = ctx.digest_slot() {
        *slot = Some(Digest {
            md,
            mdctx: Some(mdctx),
        });
    }
    debug!("set_digest: initialized {mdname}");
    1
}

/// Apply a `digest` param. With a running digest context (DigestSign path)
/// rebuild it for `mdname`; on the SIGN path (precomputed digest) only the
/// digest identity is needed, so no EVP_MD_CTX is allocated.
pub(crate) fn set_digest_param(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
    if ctx.mdctx_mut().is_some() {
        return set_digest(ctx, mdname);
    }
    let md = fetch_digest(ctx.provctx(), mdname, ctx.propq.as_ref());
    let Some(slot) = ctx.digest_slot() else {
        error!("digest param: this algorithm takes no digest");
        raise(PROV_R_INVALID_STATE);
        return 0;
    };
    // Assigning drops the previous digest; a failed fetch leaves none.
    *slot = (!md.is_null()).then_some(Digest { md, mdctx: None });
    slot.is_some() as c_int
}

/// Digest buffer, wiped with OPENSSL_cleanse when dropped (on any exit path).
struct CleansedDigest([u8; ffi::EVP_MAX_MD_SIZE]);

impl Drop for CleansedDigest {
    fn drop(&mut self) {
        unsafe { ffi::OPENSSL_cleanse(self.0.as_mut_ptr() as *mut c_void, self.0.len()) }
    }
}

/// RSA/EC digest_sign_final: finish the digest on a copy of mdctx and sign it via KMS.
///
/// `vctx` must be the live pointer from sig_newctx, not used by another call at
/// the same time. `siglen` must be a writable usize that nothing else accesses
/// during this call. `sig` must be null or point to a single buffer of
/// `sigsize` bytes. provider-signature(7) says only that the signature "should
/// not exceed sigsize bytes in length". The openssl CLI passes a buffer that is
/// valid for reads and writes and does not overlap `siglen`.
pub unsafe extern "C" fn sig_digest_sign_final(
    vctx: *mut c_void,
    sig: *mut c_uchar,
    siglen: *mut usize,
    sigsize: usize,
) -> c_int {
    debug!("signature digest_sign_final");
    let Some(ctx) = (unsafe { KmsSigCtx::from_vctx(vctx) }) else {
        error!("digest sign final: null sig context");
        raise_error(PROV_R_INVALID_STATE, "digest sign final: null sig context");
        return 0;
    };
    let Some(key) = ctx.key() else {
        error!("digest sign final: no key bound");
        raise_error(PROV_R_INVALID_KEY, "digest sign final: no key bound");
        return 0;
    };
    let Some(mdctx) = ctx.digest().and_then(|d| d.mdctx.as_ref()) else {
        error!("digest sign final: null digest context");
        raise_error(
            PROV_R_INVALID_STATE,
            "digest sign final: null digest context",
        );
        return 0;
    };

    // Expected signature length by key type: RSA = modulus bytes, EC = per-curve
    // DER maximum. Only RSA/EC reach digest-sign-final; any other type is
    // rejected.
    let expected_sig_len = match key.alg {
        KeyAlg::Rsa(_) | KeyAlg::Ec(_) => key.alg.max_sig_len(),
        _ => {
            error!("cannot determine signature size for this key");
            raise_error(
                PROV_R_INVALID_KEY,
                "cannot determine signature size for this key",
            );
            return 0;
        }
    };
    let use_pss = ctx.uses_pss();

    if siglen.is_null() {
        error!("digest sign final: null siglen out-param");
        raise_error(
            PROV_R_INVALID_STATE,
            "digest sign final: null siglen out-param",
        );
        return 0;
    }
    // SAFETY: per the doc comment. write does not read the old value, so
    // *siglen is an initialized usize from here on.
    unsafe { siglen.write(expected_sig_len) };

    // Size query: NULL sig means "report the length".
    if sig.is_null() {
        return 1;
    }
    if sigsize < expected_sig_len {
        error!("output buffer too small: {sigsize} < expected {expected_sig_len}");
        raise_error(
            PROV_R_OUTPUT_BUFFER_TOO_SMALL,
            "output buffer too small for signature",
        );
        return 0;
    }

    // RAII: cleansed on drop, whatever path exits this function.
    let mut digest = CleansedDigest([0u8; ffi::EVP_MAX_MD_SIZE]);

    // Finalize on a COPY of mdctx so the running context stays reusable.
    let Some(digest_len) = mdctx.copy_final(&mut digest.0) else {
        error!("digest sign final: digest copy/finalize failed");
        return 0;
    };
    if !check_pss_params(ctx, digest_len) {
        return 0;
    }
    let prov = ctx.provctx();
    // SAFETY: past the size query, sig is non-null; valid and not overlapping
    // siglen per the doc comment. MaybeUninit<u8> accepts any bytes, so sig
    // need not be initialized.
    let out = unsafe { std::slice::from_raw_parts_mut(sig.cast::<MaybeUninit<u8>>(), sigsize) };
    kms_sign_digest(
        &prov.kms,
        &key.kms_key_id,
        &digest.0[..digest_len],
        out,
        unsafe { &mut *siglen },
        key.alg.kind(),
        use_pss,
    )
}

// Signature algorithm table
pub static SIGS: [OSSL_ALGORITHM; 7] = [
    OSSL_ALGORITHM {
        algorithm_names: c"RSA:rsaEncryption".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: rsa::RSA_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS RSA signing".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ECDSA".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: ec::EC_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS ECDSA signing".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ED25519".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: ed25519::ED25519_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS Ed25519 signing".as_ptr(),
    },
    // Names include the FIPS 204 OID so X.509 (which carries the OID) resolves them.
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-44:MLDSA44:id-ml-dsa-44:2.16.840.1.101.3.4.3.17".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: mldsa::MLDSA_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS ML-DSA signing".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-65:MLDSA65:id-ml-dsa-65:2.16.840.1.101.3.4.3.18".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: mldsa::MLDSA_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS ML-DSA signing".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-87:MLDSA87:id-ml-dsa-87:2.16.840.1.101.3.4.3.19".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: mldsa::MLDSA_SIG_DISPATCH.as_ptr(),
        algorithm_description: c"KMS ML-DSA signing".as_ptr(),
    },
    OSSL_ALGORITHM::END,
];

// Test-only DER decoder: lets unit tests check the hand-written `*_AID`
// constants decode to the expected OID / PSS parameters.
#[cfg(test)]
pub(crate) mod aid_der {
    /// Read one DER TLV (definite length, short or long form). Returns
    /// `(tag, content, rest)`. Panics on a malformed/truncated buffer - the
    /// inputs are fixed compile-time constants, so any failure is a real defect.
    pub(crate) fn read_tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
        assert!(b.len() >= 2, "TLV too short");
        let tag = b[0];
        let l0 = b[1];
        let (len, hdr) = if l0 & 0x80 == 0 {
            (l0 as usize, 2)
        } else {
            let n = (l0 & 0x7f) as usize;
            assert!(n > 0 && b.len() >= 2 + n, "bad long-form length");
            let mut len = 0usize;
            for &byte in &b[2..2 + n] {
                len = (len << 8) | byte as usize;
            }
            (len, 2 + n)
        };
        assert!(b.len() >= hdr + len, "TLV length exceeds buffer");
        (tag, &b[hdr..hdr + len], &b[hdr + len..])
    }

    /// Decode OID content octets to a dotted-decimal string.
    pub(crate) fn oid_to_string(content: &[u8]) -> String {
        assert!(!content.is_empty(), "empty OID");
        let first = content[0] as u32;
        let mut out = format!("{}.{}", first / 40, first % 40);
        let mut val: u64 = 0;
        for &byte in &content[1..] {
            val = (val << 7) | (byte & 0x7f) as u64;
            if byte & 0x80 == 0 {
                out.push_str(&format!(".{val}"));
                val = 0;
            }
        }
        out
    }

    /// Decode `SEQUENCE { OID algorithm, ... }` and return the algorithm OID
    /// as a dotted string. Asserts no trailing bytes follow the SEQUENCE.
    pub(crate) fn algid_oid(aid: &[u8]) -> String {
        let (tag, seq, rest) = read_tlv(aid);
        assert_eq!(tag, 0x30, "AlgorithmIdentifier must be a SEQUENCE");
        assert!(rest.is_empty(), "trailing bytes after AlgorithmIdentifier");
        let (otag, oid, _) = read_tlv(seq);
        assert_eq!(otag, 0x06, "first SEQUENCE element must be an OID");
        oid_to_string(oid)
    }

    /// Assert the AlgorithmIdentifier is `SEQUENCE { OID alg, NULL }`
    /// (PKCS#1 v1.5 style, explicit NULL parameters).
    pub(crate) fn algid_oid_with_null_params(aid: &[u8]) -> String {
        let (tag, seq, rest) = read_tlv(aid);
        assert_eq!(tag, 0x30, "AlgorithmIdentifier must be a SEQUENCE");
        assert!(rest.is_empty(), "trailing bytes after AlgorithmIdentifier");
        let (otag, oid, after_oid) = read_tlv(seq);
        assert_eq!(otag, 0x06, "first SEQUENCE element must be an OID");
        let (ptag, pbody, tail) = read_tlv(after_oid);
        assert_eq!(ptag, 0x05, "parameters must be NULL");
        assert!(pbody.is_empty() && tail.is_empty(), "malformed NULL params");
        oid_to_string(oid)
    }

    /// Decoded RSASSA-PSS parameters.
    pub(crate) struct PssParams {
        pub alg_oid: String,       // must be id-RSASSA-PSS (1.2.840.113549.1.1.10)
        pub hash_oid: String,      // hashAlgorithm  [0]
        pub mgf1_oid: String,      // maskGenAlgorithm OID (id-mgf1)
        pub mgf1_hash_oid: String, // MGF1's hash parameter
        pub salt_len: u64,         // saltLength [2]
    }

    /// Decode a full RSASSA-PSS AlgorithmIdentifier:
    /// `SEQ { OID rsassaPss, SEQ { [0] {SEQ{hashOID,NULL}}, [1] {SEQ{mgf1OID,
    /// SEQ{mgf1HashOID,NULL}}}, [2] INTEGER saltLen } }`.
    pub(crate) fn pss_params(aid: &[u8]) -> PssParams {
        let (tag, seq, rest) = read_tlv(aid);
        assert_eq!(tag, 0x30, "PSS AID must be a SEQUENCE");
        assert!(rest.is_empty(), "trailing bytes after PSS AID");
        let (otag, alg_oid, after_alg) = read_tlv(seq);
        assert_eq!(otag, 0x06, "first element must be the algorithm OID");
        let (ptag, params, _) = read_tlv(after_alg);
        assert_eq!(ptag, 0x30, "RSASSA-PSS-params must be a SEQUENCE");

        // [0] hashAlgorithm
        let (t0, p0, rest0) = read_tlv(params);
        assert_eq!(t0, 0xa0, "[0] hashAlgorithm expected");
        let (_, hash_seq, _) = read_tlv(p0);
        let (_, hash_oid, _) = read_tlv(hash_seq);

        // [1] maskGenAlgorithm
        let (t1, p1, rest1) = read_tlv(rest0);
        assert_eq!(t1, 0xa1, "[1] maskGenAlgorithm expected");
        let (_, mgf_seq, _) = read_tlv(p1);
        let (_, mgf1_oid, after_mgf_oid) = read_tlv(mgf_seq);
        let (_, mgf_hash_seq, _) = read_tlv(after_mgf_oid);
        let (_, mgf1_hash_oid, _) = read_tlv(mgf_hash_seq);

        // [2] saltLength
        let (t2, p2, _) = read_tlv(rest1);
        assert_eq!(t2, 0xa2, "[2] saltLength expected");
        let (itag, salt, _) = read_tlv(p2);
        assert_eq!(itag, 0x02, "saltLength must be an INTEGER");
        let mut salt_len = 0u64;
        for &byte in salt {
            salt_len = (salt_len << 8) | byte as u64;
        }

        PssParams {
            alg_oid: oid_to_string(alg_oid),
            hash_oid: oid_to_string(hash_oid),
            mgf1_oid: oid_to_string(mgf1_oid),
            mgf1_hash_oid: oid_to_string(mgf1_hash_oid),
            salt_len,
        }
    }
}

#[cfg(test)]
mod resolve_algorithm_tests {
    use super::resolve_sign_algorithm;
    use crate::common::KmsKeyType;
    use aws_sdk_kms::types::SigningAlgorithmSpec as S;

    #[test]
    fn ec_digest_lengths_map_to_matching_ecdsa_algorithms() {
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Ec, 32, false),
            Some(S::EcdsaSha256)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Ec, 48, false),
            Some(S::EcdsaSha384)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Ec, 64, false),
            Some(S::EcdsaSha512)
        );
    }

    #[test]
    fn ec_ignores_use_pss() {
        // PSS is RSA-only; the flag must not change the EC mapping.
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Ec, 32, true),
            Some(S::EcdsaSha256)
        );
    }

    #[test]
    fn ec_unsupported_digest_length_is_rejected() {
        for n in [0usize, 20, 28, 31, 33, 63, 65, 128] {
            assert_eq!(
                resolve_sign_algorithm(KmsKeyType::Ec, n, false),
                None,
                "EC digest len {n} must be rejected"
            );
        }
    }

    #[test]
    fn rsa_pkcs1_v15_mapping_by_digest_length() {
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 32, false),
            Some(S::RsassaPkcs1V15Sha256)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 48, false),
            Some(S::RsassaPkcs1V15Sha384)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 64, false),
            Some(S::RsassaPkcs1V15Sha512)
        );
    }

    #[test]
    fn rsa_pss_mapping_by_digest_length() {
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 32, true),
            Some(S::RsassaPssSha256)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 48, true),
            Some(S::RsassaPssSha384)
        );
        assert_eq!(
            resolve_sign_algorithm(KmsKeyType::Rsa, 64, true),
            Some(S::RsassaPssSha512)
        );
    }

    #[test]
    fn rsa_pss_and_pkcs1_differ_for_same_digest_length() {
        for n in [32usize, 48, 64] {
            let pss = resolve_sign_algorithm(KmsKeyType::Rsa, n, true);
            let pkcs1 = resolve_sign_algorithm(KmsKeyType::Rsa, n, false);
            assert!(pss.is_some() && pkcs1.is_some());
            assert_ne!(pss, pkcs1, "PSS and PKCS1 must differ for digest len {n}");
        }
    }

    #[test]
    fn rsa_unsupported_digest_length_is_rejected_both_paddings() {
        for n in [0usize, 20, 31, 33, 63, 65, 256] {
            assert_eq!(resolve_sign_algorithm(KmsKeyType::Rsa, n, true), None);
            assert_eq!(resolve_sign_algorithm(KmsKeyType::Rsa, n, false), None);
        }
    }

    #[test]
    fn non_digest_sign_key_types_are_rejected() {
        // Ed25519 and ML-DSA never take the digest-sign path, regardless of
        // length or the PSS flag.
        for n in [32usize, 48, 64] {
            assert_eq!(resolve_sign_algorithm(KmsKeyType::Ed25519, n, false), None);
            assert_eq!(resolve_sign_algorithm(KmsKeyType::MlDsa, n, false), None);
            assert_eq!(resolve_sign_algorithm(KmsKeyType::Ed25519, n, true), None);
            assert_eq!(resolve_sign_algorithm(KmsKeyType::MlDsa, n, true), None);
        }
    }
}
