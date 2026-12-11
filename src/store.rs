//! Store loader - loads a KMS key from an ARN URI (scheme "arn").
//! DescribeKey resolves the key algorithm (size, curve or parameter set) and
//! checks key state/usage.

use std::ffi::{c_char, c_int, c_void};
use std::sync::{Arc, Mutex};

use crate::common::{cstr_to_str, key_type_to_ossl_name, raise_error, validate_kms_arn_format};
use crate::ctx::{KmsKey, KmsProvCtx};
use crate::ffi::{
    self, OSSL_ALGORITHM, OSSL_CALLBACK, OSSL_DISPATCH, OSSL_PARAM, OSSL_PASSPHRASE_CALLBACK,
    PROV_R_INVALID_KEY, PROV_R_INVALID_STATE,
};
use tracing::{debug, error};

/// Store loader context (one ARN -> one key).
struct KmsStoreCtx {
    kms_id: String,
    state: Mutex<StoreState>,
    provctx: Arc<KmsProvCtx>,
}

#[derive(Default)]
struct StoreState {
    loaded: bool,
    has_error: bool,
}

/// `provctx` must be this provider's provctx. `uri` must be a NUL-terminated C
/// string, alive for this call.
unsafe extern "C" fn kms_store_open(provctx: *mut c_void, uri: *const c_char) -> *mut c_void {
    let uri_str = unsafe { cstr_to_str(uri) };
    debug!("Store open requested for URI: {uri_str}");

    if !validate_kms_arn_format(uri_str) {
        error!("store open: not a valid KMS key ARN: '{uri_str}'");
        raise_error(
            PROV_R_INVALID_KEY,
            &format!(
                "not a valid KMS key ARN: '{uri_str}' (expected \
                 arn:<partition>:kms:<region>:<account>:key/... or :alias/...)"
            ),
        );
        return std::ptr::null_mut();
    }

    let Some(provctx) = (unsafe { KmsProvCtx::arc_from_raw(provctx) }) else {
        error!("store open: null provctx");
        raise_error(PROV_R_INVALID_STATE, "store open: null provctx");
        return std::ptr::null_mut();
    };

    let ctx = Box::new(KmsStoreCtx {
        kms_id: uri_str.to_string(),
        state: Mutex::new(StoreState::default()),
        provctx,
    });

    debug!("Store context created successfully for: {uri_str}");
    Box::into_raw(ctx) as *mut c_void
}

/// `loaderctx` must be a ctx from `kms_store_open`, not yet closed, alive for
/// this call. `object_cb` must use the params only during the call: not change
/// their data, and not keep it or the `*const KmsKey` the "reference" param
/// holds after it returns. OpenSSL runs keymgmt load inside `object_cb`, so
/// load takes its own count before the store drops its own.
unsafe extern "C" fn kms_store_load(
    loaderctx: *mut c_void,
    object_cb: Option<OSSL_CALLBACK>,
    object_cbarg: *mut c_void,
    _pw_cb: Option<OSSL_PASSPHRASE_CALLBACK>,
    _pw_cbarg: *mut c_void,
) -> c_int {
    debug!("Running kms_store_load");
    let Some(ctx) = (unsafe { (loaderctx as *const KmsStoreCtx).as_ref() }) else {
        error!("Store context is NULL");
        raise_error(PROV_R_INVALID_STATE, "store load: null loader context");
        return 0;
    };
    let Some(object_cb) = object_cb else {
        error!("store load: null object callback");
        raise_error(PROV_R_INVALID_STATE, "store load: null object callback");
        return 0;
    };

    {
        let Ok(state) = ctx.state.lock() else {
            error!("store load: state lock poisoned");
            raise_error(PROV_R_INVALID_STATE, "store load: state lock poisoned");
            return 0;
        };
        if state.loaded {
            debug!("Key already loaded");
            return 0;
        }
        if state.has_error {
            error!("store load: an earlier load on this context failed");
            raise_error(
                PROV_R_INVALID_STATE,
                "store load: an earlier load on this context failed",
            );
            return 0;
        }
    }

    let set_error = || {
        if let Ok(mut state) = ctx.state.lock() {
            state.has_error = true;
        }
    };

    debug!("Loading KMS key: {}", ctx.kms_id);

    let provctx = &ctx.provctx;

    let alg = match provctx.kms.describe_key(&ctx.kms_id) {
        Ok(alg) => alg,
        Err(msg) => {
            error!("{msg}");
            raise_error(PROV_R_INVALID_KEY, &msg);
            set_error();
            return 0;
        }
    };

    let key_type_name = key_type_to_ossl_name(alg);

    let key = Arc::new(KmsKey::new(
        ctx.kms_id.clone(),
        alg,
        Arc::clone(&ctx.provctx),
        Vec::new(),
    ));
    let mut key_ptr: *const KmsKey = Arc::into_raw(key);

    // type = OSSL_OBJECT_PKEY routes this object to a provider-keymgmt: the
    // core uses this provider's keymgmt named by the "data-type" param below
    // and hands it the "reference" via its load function.
    let mut object_type: c_int = ffi::OSSL_OBJECT_PKEY;
    let params = [
        ffi::param_construct_int(c"type".as_ptr(), &mut object_type),
        // Pass &key_ptr (pointer-to-pointer) so the reference is just the
        // pointer bytes.
        ffi::param_construct_octet_string(
            c"reference".as_ptr(),
            &mut key_ptr as *mut *const KmsKey as *mut c_void,
            std::mem::size_of::<*const KmsKey>(),
        ),
        ffi::param_construct_utf8_string(
            c"data-type".as_ptr(),
            key_type_name.as_ptr() as *mut c_char,
            key_type_name.to_bytes().len(),
        ),
        OSSL_PARAM::END,
    ];

    debug!("Calling object callback with key type: {key_type_name:?}");
    let ret = unsafe { object_cb(params.as_ptr(), object_cbarg) };

    // SAFETY: key_ptr came from Arc::into_raw above, and object_cb did not
    // change it or keep it (doc comment); this releases the count made there.
    unsafe { drop(Arc::from_raw(key_ptr)) };

    if ret != 0 {
        if let Ok(mut state) = ctx.state.lock() {
            state.loaded = true;
        }
        debug!("Successfully loaded KMS key: {}", ctx.kms_id);
    } else {
        set_error();
        error!("Object callback failed for key: {}", ctx.kms_id);
    }

    ret
}

/// Accepts and ignores the params (e.g. "properties" from -propquery): this
/// loader fetches nothing and returns the one key behind the ARN.
unsafe extern "C" fn kms_store_set_ctx_params(
    _loaderctx: *mut c_void,
    _params: *const OSSL_PARAM,
) -> c_int {
    1
}

/// `loaderctx` must be a ctx from `kms_store_open`, not yet closed, alive for
/// this call.
unsafe extern "C" fn kms_store_eof(loaderctx: *mut c_void) -> c_int {
    let Some(ctx) = (unsafe { (loaderctx as *const KmsStoreCtx).as_ref() }) else {
        return 1;
    };
    match ctx.state.lock() {
        Ok(state) => (state.loaded || state.has_error) as c_int,
        Err(_) => 1,
    }
}

/// `loaderctx` must be a pointer returned by `kms_store_open` that has not
/// been closed yet, and nothing else may use it during or after this call.
unsafe extern "C" fn kms_store_close(loaderctx: *mut c_void) -> c_int {
    if !loaderctx.is_null() {
        // SAFETY: loaderctx came from Box::into_raw in kms_store_open; per the doc
        // comment it is not closed yet and not used after this call.
        let ctx = unsafe { Box::from_raw(loaderctx as *mut KmsStoreCtx) };
        debug!("Running kms_store_close");
        debug!("Cleaning up store context for key: {}", ctx.kms_id);
        drop(ctx);
    }
    1
}

static KMS_STORE_FUNCTIONS: [OSSL_DISPATCH; 6] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_STORE_OPEN,
        kms_store_open as ffi::StoreOpenFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_STORE_SET_CTX_PARAMS,
        kms_store_set_ctx_params as ffi::StoreSetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_STORE_LOAD,
        kms_store_load as ffi::StoreLoadFn
    ),
    dispatch_entry!(ffi::OSSL_FUNC_STORE_EOF, kms_store_eof as ffi::StoreEofFn),
    dispatch_entry!(
        ffi::OSSL_FUNC_STORE_CLOSE,
        kms_store_close as ffi::StoreCloseFn
    ),
    OSSL_DISPATCH::END,
];

/// URI scheme: "arn" for direct KMS ARN.
pub static KMS_STORE: [OSSL_ALGORITHM; 2] = [
    OSSL_ALGORITHM {
        algorithm_names: c"arn".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KMS_STORE_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS key ARN store loader".as_ptr(),
    },
    OSSL_ALGORITHM::END,
];
