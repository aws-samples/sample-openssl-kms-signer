//! Provider context and key object

use std::sync::{Arc, Mutex};

use crate::common::{KeyAlg, raise_error};
use crate::ffi::{OSSL_LIB_CTX, PROV_R_FAILED_TO_GET_PARAMETER};
use crate::kms::KmsClient;
use std::ffi::c_void;
use tracing::{debug, error};

/// Provider context. OpenSSL's `provctx` is `Arc::into_raw` of it; keys and
/// other contexts each hold an `Arc`.
pub struct KmsProvCtx {
    pub kms: KmsClient,
    /// Child library context mirroring the application's providers.
    libctx: *mut OSSL_LIB_CTX,
}

// SAFETY: Sync: ossl-guide-libraries-introduction(7): "it is always safe to use
// an OSSL_LIB_CTX in multiple threads". The pointer never changes after init and
// nothing calls OSSL_LIB_CTX_load_config, which OSSL_LIB_CTX(3) says must not
// run concurrently. Send: KmsProvCtx has no Drop impl; only provider_teardown
// frees libctx, so dropping a KmsProvCtx on another thread frees nothing of
// OpenSSL's. `kms` is checked by the assertion at the end of this file.
unsafe impl Send for KmsProvCtx {}
unsafe impl Sync for KmsProvCtx {}

impl KmsProvCtx {
    /// # Safety
    /// `libctx` must be null or an `OSSL_LIB_CTX` the caller owns and hands
    /// over (e.g. from `OSSL_LIB_CTX_new_child`); nothing else may free it.
    pub(crate) unsafe fn new(kms: KmsClient, libctx: *mut OSSL_LIB_CTX) -> Self {
        KmsProvCtx { kms, libctx }
    }

    /// The child library context (null only in unit tests).
    pub fn libctx(&self) -> *mut OSSL_LIB_CTX {
        self.libctx
    }

    /// Consume the context and hand its library context to the caller for
    /// freeing.
    pub(crate) fn into_libctx(self) -> *mut OSSL_LIB_CTX {
        self.libctx
    }

    /// Take a new strong reference to the context behind a `provctx` pointer.
    ///
    /// # Safety
    /// A non-null `provctx` must be the pointer `OSSL_provider_init` produced
    /// with `Arc::into_raw`, and `provider_teardown` must not have consumed it.
    pub(crate) unsafe fn arc_from_raw(provctx: *const c_void) -> Option<Arc<KmsProvCtx>> {
        if provctx.is_null() {
            return None;
        }
        let p = provctx as *const KmsProvCtx;
        // SAFETY: the increment gives the returned Arc its own strong count.
        unsafe {
            Arc::increment_strong_count(p);
            Some(Arc::from_raw(p))
        }
    }
}

/// Key object passed through OpenSSL's provider callback boundary.
pub struct KmsKey {
    pub kms_key_id: String,
    pub alg: KeyAlg,
    provctx: Arc<KmsProvCtx>,
    /// Cached SubjectPublicKeyInfo DER: seeded from a KMS KEY PEM, else empty until fetched.
    spki_der: Mutex<Vec<u8>>,
}

impl KmsKey {
    pub(crate) fn new(
        kms_key_id: String,
        alg: KeyAlg,
        provctx: Arc<KmsProvCtx>,
        spki_der: Vec<u8>,
    ) -> Self {
        KmsKey {
            kms_key_id,
            alg,
            provctx,
            spki_der: Mutex::new(spki_der),
        }
    }

    pub fn provctx(&self) -> &KmsProvCtx {
        &self.provctx
    }

    /// # Safety
    /// A non-null `keydata` must be a live `KmsKey` from this provider's
    /// keymgmt, and must stay live for as long as the returned reference is
    /// used.
    pub(crate) unsafe fn from_keydata<'a>(keydata: *const c_void) -> Option<&'a KmsKey> {
        unsafe { (keydata as *const KmsKey).as_ref() }
    }

    /// Take a new strong reference to the key behind a callback's `keydata`.
    ///
    /// # Safety
    /// A non-null `keydata` must be a `KmsKey` this provider created with
    /// `Arc::into_raw` and has not yet released with `Arc::from_raw`.
    pub(crate) unsafe fn arc_from_keydata(keydata: *const c_void) -> Option<Arc<KmsKey>> {
        if keydata.is_null() {
            return None;
        }
        let p = keydata as *const KmsKey;
        // SAFETY: the increment gives the returned Arc its own strong count.
        unsafe {
            Arc::increment_strong_count(p);
            Some(Arc::from_raw(p))
        }
    }

    /// The cached SPKI DER (empty if not cached).
    pub fn cached_spki_der(&self) -> Vec<u8> {
        // A poisoned lock reads as empty; keymgmt validate then skips the comparison.
        self.spki_der.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Whether an SPKI DER is cached (no copy).
    pub fn has_cached_spki_der(&self) -> bool {
        self.spki_der.lock().map(|g| !g.is_empty()).unwrap_or(false)
    }

    /// One GetPublicKey call, bypassing the cache. On failure raises an OpenSSL
    /// error and returns None.
    fn get_spki_der(&self) -> Option<Vec<u8>> {
        let provctx = self.provctx();
        match provctx.kms.get_public_key(&self.kms_key_id) {
            Ok(der) => Some(der),
            Err(msg) => {
                error!("{msg}");
                raise_error(PROV_R_FAILED_TO_GET_PARAMETER, &msg);
                None
            }
        }
    }

    /// SPKI DER, fetched from KMS on first use and then cached. None on
    /// failure; a failed KMS call raises an OpenSSL error.
    pub fn load_and_cache_spki_der(&self) -> Option<Vec<u8>> {
        {
            let cached = self.spki_der.lock().ok()?;
            if !cached.is_empty() {
                return Some(cached.clone());
            }
        }
        debug!("Cache miss, calling GetPublicKey for: {}", self.kms_key_id);
        let der = self.get_spki_der()?;
        if let Ok(mut cached) = self.spki_der.lock()
            && cached.is_empty()
        {
            *cached = der.clone();
        }
        Some(der)
    }

    /// SPKI DER fetched from KMS, bypassing the cache.
    pub fn fetch_spki_der_fresh(&self) -> Option<Vec<u8>> {
        self.get_spki_der()
    }
}

/// Compile-time check that the provider objects may be shared across threads
/// (OpenSSL may call from any thread). `KmsClient` is checked on its own
/// because `unsafe impl Send/Sync for KmsProvCtx` would hide a regression in it.
const _: fn() = || {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<KmsClient>();
    send_sync::<KmsKey>();
};
