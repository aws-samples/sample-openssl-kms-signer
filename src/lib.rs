#[macro_use]
mod macros;

pub mod asn1;
mod common;
mod ctx;
mod decoder;
mod encoder;
mod ffi;
mod keymgmt;
mod kms;
mod model;
mod owned;
mod params;
mod sig;
mod store;

use std::ffi::{c_int, c_void};

use ctx::KmsProvCtx;
use ffi::{
    OSSL_ALGORITHM, OSSL_CORE_HANDLE, OSSL_DISPATCH, OSSL_PARAM, OSSL_PARAM_INTEGER,
    OSSL_PARAM_UTF8_PTR,
};
use params::ParamsMut;
use std::sync::Arc;
use tracing::{debug, error};

// Version from Cargo.toml at compile time, so it can't drift from the package.
const KMS_PROV_VERSION: &std::ffi::CStr = match std::ffi::CStr::from_bytes_with_nul(
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes(),
) {
    Ok(v) => v,
    Err(_) => panic!("CARGO_PKG_VERSION contains an interior NUL byte"),
};
const PROV_NAME: &std::ffi::CStr = c"OpenSSL Provider for CLI Signing with AWS KMS";
const PROV_BUILDINFO: &std::ffi::CStr = KMS_PROV_VERSION;

static PROV_FNS: [OSSL_DISPATCH; 5] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
        gettable_params as ffi::ProviderGettableParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_PROVIDER_GET_PARAMS,
        get_params as ffi::ProviderGetParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        query as ffi::ProviderQueryFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_PROVIDER_TEARDOWN,
        provider_teardown as ffi::ProviderTeardownFn
    ),
    OSSL_DISPATCH::END,
];

/// # Safety
/// `handle` and `in_dispatch` must be the values the OpenSSL core passes to
/// this provider's init. `out` and `provctx` must be valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_provider_init(
    handle: *const OSSL_CORE_HANDLE,
    in_dispatch: *const OSSL_DISPATCH,
    out: *mut *const OSSL_DISPATCH,
    provctx: *mut *mut c_void,
) -> c_int {
    let result = std::panic::catch_unwind(|| {
        // try_init leaves an existing subscriber alone; colours only on a terminal.
        if let Some(filter) = common::log_filter() {
            use std::io::IsTerminal as _;
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal())
                .try_init()
                .ok();
        }

        if out.is_null() || provctx.is_null() {
            error!("OSSL_provider_init called with null out-params");
            common::raise(ffi::ERR_R_INTERNAL_ERROR);
            return 0;
        }

        let kms = kms::KmsClient::new();

        // SAFETY: handle and in_dispatch are the values OpenSSL passed to this
        // init (see the doc comment). OpenSSL returns a new context or NULL,
        // which is checked below.
        let libctx = unsafe { ffi::OSSL_LIB_CTX_new_child(handle, in_dispatch) };
        if libctx.is_null() {
            error!("OSSL_LIB_CTX_new_child failed");
            common::raise(ffi::ERR_R_INTERNAL_ERROR);
            return 0;
        }

        // SAFETY: libctx was just created above and is handed over; only
        // provider_teardown frees it.
        let ctx = Arc::new(unsafe { KmsProvCtx::new(kms, libctx) });

        // SAFETY: out and provctx are non-null (checked above) and valid for
        // writes (see the doc comment). PROV_FNS is 'static and END-terminated, so
        // *out stays valid however long OpenSSL keeps it.
        unsafe {
            *provctx = Arc::into_raw(ctx) as *mut c_void;
            *out = PROV_FNS.as_ptr();
        }
        debug!("kmssigner provider initialized");
        1
    });

    match result {
        Ok(ret) => ret,
        Err(_) => {
            common::raise_error(
                ffi::ERR_R_INTERNAL_ERROR,
                "provider initialization panicked",
            );
            0
        }
    }
}

/// `provctx` must be the pointer from OSSL_provider_init, not freed yet. If a
/// key, signature context or store loader context still holds the provider
/// context, teardown logs and does not free the library context.
unsafe extern "C" fn provider_teardown(provctx: *mut c_void) {
    if !provctx.is_null() {
        // SAFETY: provctx came from Arc::into_raw in OSSL_provider_init and this
        // is the only Arc::from_raw for that count.
        let ctx = unsafe { Arc::from_raw(provctx as *const KmsProvCtx) };
        let Some(ctx) = Arc::into_inner(ctx) else {
            error!(
                "provider_teardown: other provider context references still live; \
                 not freeing the library context"
            );
            return;
        };
        let libctx = ctx.into_libctx();
        // SAFETY: libctx is null or the child libctx from OSSL_LIB_CTX_new_child,
        // owned by ctx until into_libctx, and no Arc to ctx remains; this is its
        // only free. OSSL_LIB_CTX(3): "If the argument is NULL, nothing is done."
        unsafe { ffi::OSSL_LIB_CTX_free(libctx) };
    }
}

// openssl list -providers shows name, version, status; -verbose adds buildinfo.
static GETTABLE_PARAMS: [OSSL_PARAM; 5] = [
    OSSL_PARAM::template(c"name".as_ptr(), OSSL_PARAM_UTF8_PTR, 0),
    OSSL_PARAM::template(c"version".as_ptr(), OSSL_PARAM_UTF8_PTR, 0),
    OSSL_PARAM::template(c"buildinfo".as_ptr(), OSSL_PARAM_UTF8_PTR, 0),
    OSSL_PARAM::template(c"status".as_ptr(), OSSL_PARAM_INTEGER, 0),
    OSSL_PARAM::END,
];

unsafe extern "C" fn gettable_params(_provctx: *mut c_void) -> *const OSSL_PARAM {
    debug!("gettable_params called");
    GETTABLE_PARAMS.as_ptr()
}

/// `params` must be an END-terminated OSSL_PARAM array, writable and
/// valid for this call, that nothing else uses during it.
unsafe extern "C" fn get_params(_provctx: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    debug!("get_params called");
    let Some(mut params) = (unsafe { ParamsMut::from_raw(params) }) else {
        return 1;
    };
    for (key, value) in [
        (c"name", PROV_NAME),
        (c"version", KMS_PROV_VERSION),
        (c"buildinfo", PROV_BUILDINFO),
    ] {
        if let Some(mut p) = params.find(key)
            && !p.set_utf8_ptr(value)
        {
            return 0;
        }
    }
    // Always 1: the provider has no error state.
    if let Some(mut p) = params.find(c"status")
        && !p.set_int(1)
    {
        return 0;
    }
    1
}

/// `no_store` must point to a writable int for this call.
unsafe extern "C" fn query(
    _provctx: *mut c_void,
    operation_id: c_int,
    no_store: *mut c_int,
) -> *const OSSL_ALGORITHM {
    // OSSL_OP_* names, for the debug log.
    let op_name = match operation_id {
        1 => "DIGEST",
        2 => "CIPHER",
        3 => "MAC",
        4 => "KDF",
        5 => "RAND",
        10 => "KEYMGMT",
        11 => "KEYEXCH",
        12 => "SIGNATURE",
        13 => "ASYM_CIPHER",
        14 => "KEM",
        15 => "SKEYMGMT",
        20 => "ENCODER",
        21 => "DECODER",
        22 => "STORE",
        _ => "?",
    };
    debug!("query: operation_id = {operation_id} ({op_name})");
    if !no_store.is_null() {
        unsafe { *no_store = 0 };
    }
    match operation_id {
        ffi::OSSL_OP_SIGNATURE => sig::SIGS.as_ptr(),
        ffi::OSSL_OP_KEYMGMT => keymgmt::KEYMGMTS.as_ptr(),
        ffi::OSSL_OP_STORE => store::KMS_STORE.as_ptr(),
        ffi::OSSL_OP_ENCODER => encoder::KMS_ENCODERS.as_ptr(),
        ffi::OSSL_OP_DECODER => decoder::KMS_DECODERS.as_ptr(),
        _ => std::ptr::null(),
    }
}
