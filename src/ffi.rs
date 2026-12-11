//! Minimal FFI for the OpenSSL provider ABI and the libcrypto helper functions this provider uses.
//!
//! Taken from the OpenSSL 3.5.0 headers under:
//! <https://github.com/openssl/openssl/tree/openssl-3.5.0/include/openssl>
//! They also match the OpenSSL 4.0.0 headers.

#![allow(non_camel_case_types, non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};

// Opaque types
#[repr(C)]
pub struct OSSL_CORE_HANDLE {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct OSSL_CORE_BIO {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct OSSL_LIB_CTX {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct BIO {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct EVP_MD {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct EVP_MD_CTX {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct ENGINE {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct ASN1_PCTX {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct OSSL_DECODER_CTX {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct OSSL_DISPATCH {
    pub function_id: c_int,
    pub function: *mut c_void,
}
// SAFETY: only an integer and a raw pointer, no interior mutability, so a
// shared & can only read the fields.
unsafe impl Sync for OSSL_DISPATCH {}

impl OSSL_DISPATCH {
    pub const END: OSSL_DISPATCH = OSSL_DISPATCH {
        function_id: 0,
        function: std::ptr::null_mut(),
    };
}

#[repr(C)]
pub struct OSSL_ALGORITHM {
    pub algorithm_names: *const c_char,
    pub property_definition: *const c_char,
    pub implementation: *const OSSL_DISPATCH,
    pub algorithm_description: *const c_char,
}
// SAFETY: only raw pointers, no interior mutability, so a shared & can only
// read the fields.
unsafe impl Sync for OSSL_ALGORITHM {}

impl OSSL_ALGORITHM {
    pub const END: OSSL_ALGORITHM = OSSL_ALGORITHM {
        algorithm_names: std::ptr::null(),
        property_definition: std::ptr::null(),
        implementation: std::ptr::null(),
        algorithm_description: std::ptr::null(),
    };
}

#[repr(C)]
pub struct OSSL_PARAM {
    pub key: *const c_char,
    pub data_type: c_uint,
    pub data: *mut c_void,
    pub data_size: usize,
    pub return_size: usize,
}
// SAFETY: only integers and raw pointers, no interior mutability, so a shared
// & can only read the fields. Writing through `data` needs its own unsafe block.
unsafe impl Sync for OSSL_PARAM {}

pub const OSSL_PARAM_UNMODIFIED: usize = usize::MAX;

impl OSSL_PARAM {
    pub const END: OSSL_PARAM = OSSL_PARAM {
        key: std::ptr::null(),
        data_type: 0,
        data: std::ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    };

    /// Template entry for gettable/settable tables (data == NULL).
    pub const fn template(key: *const c_char, data_type: c_uint, data_size: usize) -> Self {
        OSSL_PARAM {
            key,
            data_type,
            data: std::ptr::null_mut(),
            data_size,
            return_size: OSSL_PARAM_UNMODIFIED,
        }
    }
}

/// Construct an int param pointing at `data` (like OSSL_PARAM_construct_int).
pub fn param_construct_int(key: *const c_char, data: *mut c_int) -> OSSL_PARAM {
    OSSL_PARAM {
        key,
        data_type: OSSL_PARAM_INTEGER,
        data: data as *mut c_void,
        data_size: std::mem::size_of::<c_int>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// Construct a utf8 string param (like OSSL_PARAM_construct_utf8_string).
/// `len` is stored as given (without the NUL), see data_size in
/// <https://docs.openssl.org/3.5/man3/OSSL_PARAM/>
pub fn param_construct_utf8_string(
    key: *const c_char,
    data: *mut c_char,
    len: usize,
) -> OSSL_PARAM {
    OSSL_PARAM {
        key,
        data_type: OSSL_PARAM_UTF8_STRING,
        data: data as *mut c_void,
        data_size: len,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// Construct an octet string param (like OSSL_PARAM_construct_octet_string).
pub fn param_construct_octet_string(
    key: *const c_char,
    data: *mut c_void,
    len: usize,
) -> OSSL_PARAM {
    OSSL_PARAM {
        key,
        data_type: OSSL_PARAM_OCTET_STRING,
        data,
        data_size: len,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// Runtime OpenSSL version string or "unknown" if libcrypto returns null.
pub fn openssl_version() -> String {
    let p = unsafe { OpenSSL_version(OPENSSL_VERSION) };
    if p.is_null() {
        return "unknown".to_string();
    }
    // SAFETY: OpenSSL_version(3): "OpenSSL_version() returns constant strings."
    unsafe { std::ffi::CStr::from_ptr(p) }
        .to_string_lossy()
        .into_owned()
}

/// Runtime OpenSSL version number (e.g. 0x40000000 for 4.0.0).
pub fn openssl_version_num() -> c_ulong {
    unsafe { OpenSSL_version_num() }
}

// Callback typedefs
pub type OSSL_CALLBACK = unsafe extern "C" fn(params: *const OSSL_PARAM, arg: *mut c_void) -> c_int;
pub type OSSL_PASSPHRASE_CALLBACK = unsafe extern "C" fn(
    pass: *mut c_char,
    pass_size: usize,
    pass_len: *mut usize,
    params: *const OSSL_PARAM,
    arg: *mut c_void,
) -> c_int;

// Operation ids
pub const OSSL_OP_KEYMGMT: c_int = 10;
pub const OSSL_OP_SIGNATURE: c_int = 12;
pub const OSSL_OP_ENCODER: c_int = 20;
pub const OSSL_OP_DECODER: c_int = 21;
pub const OSSL_OP_STORE: c_int = 22;

// Provider function ids
pub const OSSL_FUNC_PROVIDER_TEARDOWN: c_int = 1024;
pub const OSSL_FUNC_PROVIDER_GETTABLE_PARAMS: c_int = 1025;
pub const OSSL_FUNC_PROVIDER_GET_PARAMS: c_int = 1026;
pub const OSSL_FUNC_PROVIDER_QUERY_OPERATION: c_int = 1027;

// Keymgmt function ids
pub const OSSL_FUNC_KEYMGMT_LOAD: c_int = 8;
pub const OSSL_FUNC_KEYMGMT_FREE: c_int = 10;
pub const OSSL_FUNC_KEYMGMT_GET_PARAMS: c_int = 11;
pub const OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS: c_int = 12;
pub const OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME: c_int = 20;
pub const OSSL_FUNC_KEYMGMT_HAS: c_int = 21;
pub const OSSL_FUNC_KEYMGMT_VALIDATE: c_int = 22;
pub const OSSL_FUNC_KEYMGMT_EXPORT: c_int = 42;
pub const OSSL_FUNC_KEYMGMT_EXPORT_TYPES: c_int = 43;

// Signature function ids
pub const OSSL_FUNC_SIGNATURE_NEWCTX: c_int = 1;
pub const OSSL_FUNC_SIGNATURE_SIGN_INIT: c_int = 2;
pub const OSSL_FUNC_SIGNATURE_SIGN: c_int = 3;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT: c_int = 8;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE: c_int = 9;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL: c_int = 10;
pub const OSSL_FUNC_SIGNATURE_DIGEST_SIGN: c_int = 11;
pub const OSSL_FUNC_SIGNATURE_FREECTX: c_int = 16;
pub const OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS: c_int = 18;
pub const OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS: c_int = 19;
pub const OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS: c_int = 20;
pub const OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS: c_int = 21;

// Store function ids
pub const OSSL_FUNC_STORE_OPEN: c_int = 1;
pub const OSSL_FUNC_STORE_SET_CTX_PARAMS: c_int = 4;
pub const OSSL_FUNC_STORE_LOAD: c_int = 5;
pub const OSSL_FUNC_STORE_EOF: c_int = 6;
pub const OSSL_FUNC_STORE_CLOSE: c_int = 7;

// Decoder function ids
pub const OSSL_FUNC_DECODER_NEWCTX: c_int = 1;
pub const OSSL_FUNC_DECODER_FREECTX: c_int = 2;
pub const OSSL_FUNC_DECODER_DOES_SELECTION: c_int = 10;
pub const OSSL_FUNC_DECODER_DECODE: c_int = 11;

// Encoder function ids
pub const OSSL_FUNC_ENCODER_NEWCTX: c_int = 1;
pub const OSSL_FUNC_ENCODER_FREECTX: c_int = 2;
pub const OSSL_FUNC_ENCODER_DOES_SELECTION: c_int = 10;
pub const OSSL_FUNC_ENCODER_ENCODE: c_int = 11;

// Param data types
pub const OSSL_PARAM_INTEGER: c_uint = 1;
pub const OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2;
pub const OSSL_PARAM_UTF8_STRING: c_uint = 4;
pub const OSSL_PARAM_OCTET_STRING: c_uint = 5;
pub const OSSL_PARAM_UTF8_PTR: c_uint = 6;

// Keymgmt selections
pub const OSSL_KEYMGMT_SELECT_PRIVATE_KEY: c_int = 0x01;
pub const OSSL_KEYMGMT_SELECT_PUBLIC_KEY: c_int = 0x02;
pub const OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS: c_int = 0x04;
pub const OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS: c_int = 0x80;
pub const OSSL_KEYMGMT_SELECT_ALL: c_int = 0x87;
pub const EVP_PKEY_PUBLIC_KEY: c_int =
    OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_ALL_PARAMETERS;
pub const OSSL_KEYMGMT_SELECT_ALL_PARAMETERS: c_int =
    OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS;

// Object types
pub const OSSL_OBJECT_PKEY: c_int = 2;

// Error library / reason codes
pub const ERR_LIB_PROV: c_int = 57;

pub const ERR_RFLAGS_OFFSET: u64 = 18;
pub const ERR_RFLAG_FATAL: u64 = 0x1 << ERR_RFLAGS_OFFSET;
pub const ERR_RFLAG_COMMON: u64 = 0x2 << ERR_RFLAGS_OFFSET;
pub const ERR_R_FATAL: c_int = (ERR_RFLAG_FATAL | ERR_RFLAG_COMMON) as c_int;
pub const ERR_R_MALLOC_FAILURE: c_int = 256 | ERR_R_FATAL;
pub const ERR_R_INTERNAL_ERROR: c_int = 259 | ERR_R_FATAL;

pub const PROV_R_BAD_ENCODING: c_int = 141;
pub const PROV_R_DIGEST_NOT_ALLOWED: c_int = 174;
pub const PROV_R_FAILED_TO_GET_PARAMETER: c_int = 103;
pub const PROV_R_FAILED_TO_SIGN: c_int = 175;
pub const PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE: c_int = 165;
pub const PROV_R_INVALID_DIGEST: c_int = 122;
pub const PROV_R_INVALID_INPUT_LENGTH: c_int = 230;
pub const PROV_R_INVALID_KEY: c_int = 158;
pub const PROV_R_INVALID_MGF1_MD: c_int = 167;
pub const PROV_R_INVALID_SALT_LENGTH: c_int = 112;
pub const PROV_R_INVALID_STATE: c_int = 212;
pub const PROV_R_NOT_SUPPORTED: c_int = 136;
pub const PROV_R_OUTPUT_BUFFER_TOO_SMALL: c_int = 106;

// OpenSSL_version() selector; its value is in the header, not the man page.
pub const OPENSSL_VERSION: c_int = 0;

// RSA constants
pub const RSA_PKCS1_PADDING: c_int = 1;
pub const RSA_PKCS1_PSS_PADDING: c_int = 6;
pub const RSA_PSS_SALTLEN_DIGEST: c_int = -1;
pub const RSA_PSS_SALTLEN_AUTO: c_int = -2;
pub const RSA_PSS_SALTLEN_MAX: c_int = -3;
pub const RSA_PSS_SALTLEN_AUTO_DIGEST_MAX: c_int = -4;

// EVP constants
pub const EVP_MAX_MD_SIZE: usize = 64;

// libcrypto externs
unsafe extern "C" {
    // Library context
    pub fn OSSL_LIB_CTX_new_child(
        handle: *const OSSL_CORE_HANDLE,
        in_dispatch: *const OSSL_DISPATCH,
    ) -> *mut OSSL_LIB_CTX;
    pub fn OSSL_LIB_CTX_free(ctx: *mut OSSL_LIB_CTX);

    // Error stack
    pub fn ERR_new();
    pub fn ERR_set_debug(file: *const c_char, line: c_int, func: *const c_char);
    pub fn ERR_set_error(lib: c_int, reason: c_int, fmt: *const c_char, ...);

    // OSSL_PARAM helpers
    pub fn OSSL_PARAM_locate(params: *mut OSSL_PARAM, key: *const c_char) -> *mut OSSL_PARAM;
    pub fn OSSL_PARAM_locate_const(
        params: *const OSSL_PARAM,
        key: *const c_char,
    ) -> *const OSSL_PARAM;
    pub fn OSSL_PARAM_set_int(p: *mut OSSL_PARAM, val: c_int) -> c_int;
    pub fn OSSL_PARAM_set_size_t(p: *mut OSSL_PARAM, val: usize) -> c_int;
    pub fn OSSL_PARAM_set_utf8_string(p: *mut OSSL_PARAM, val: *const c_char) -> c_int;
    pub fn OSSL_PARAM_set_utf8_ptr(p: *mut OSSL_PARAM, val: *const c_char) -> c_int;
    pub fn OSSL_PARAM_set_octet_string(p: *mut OSSL_PARAM, val: *const c_void, len: usize)
    -> c_int;
    pub fn OSSL_PARAM_get_int(p: *const OSSL_PARAM, val: *mut c_int) -> c_int;
    pub fn OSSL_PARAM_get_utf8_string(
        p: *const OSSL_PARAM,
        val: *mut *mut c_char,
        max_len: usize,
    ) -> c_int;
    pub fn OSSL_PARAM_free(params: *mut OSSL_PARAM);

    // BIO
    pub fn BIO_new_from_core_bio(libctx: *mut OSSL_LIB_CTX, bio: *mut OSSL_CORE_BIO) -> *mut BIO;
    pub fn BIO_read_ex(
        bio: *mut BIO,
        data: *mut c_void,
        dlen: usize,
        readbytes: *mut usize,
    ) -> c_int;
    pub fn BIO_write_ex(
        bio: *mut BIO,
        data: *const c_void,
        dlen: usize,
        written: *mut usize,
    ) -> c_int;
    pub fn BIO_free(bio: *mut BIO) -> c_int;

    // PEM
    pub fn PEM_read_bio(
        bio: *mut BIO,
        name: *mut *mut c_char,
        header: *mut *mut c_char,
        data: *mut *mut c_uchar,
        len: *mut c_long,
    ) -> c_int;
    pub fn PEM_write_bio(
        bio: *mut BIO,
        name: *const c_char,
        header: *const c_char,
        data: *const c_uchar,
        len: c_long,
    ) -> c_int;

    // CRYPTO alloc (for buffers returned by PEM_read_bio)
    pub fn CRYPTO_free(ptr: *mut c_void, file: *const c_char, line: c_int);

    // EVP digest
    pub fn EVP_MD_fetch(
        libctx: *mut OSSL_LIB_CTX,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut EVP_MD;
    pub fn EVP_MD_free(md: *mut EVP_MD);
    pub fn OpenSSL_version(t: c_int) -> *const c_char;
    pub fn OpenSSL_version_num() -> c_ulong;
    pub fn EVP_MD_get_size(md: *const EVP_MD) -> c_int;
    pub fn EVP_MD_get0_name(md: *const EVP_MD) -> *const c_char;
    pub fn EVP_MD_is_a(md: *const EVP_MD, name: *const c_char) -> c_int;
    pub fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    pub fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    pub fn EVP_MD_CTX_copy_ex(out: *mut EVP_MD_CTX, input: *const EVP_MD_CTX) -> c_int;
    pub fn EVP_DigestInit_ex(ctx: *mut EVP_MD_CTX, md: *const EVP_MD, engine: *mut ENGINE)
    -> c_int;
    pub fn EVP_DigestUpdate(ctx: *mut EVP_MD_CTX, data: *const c_void, count: usize) -> c_int;
    pub fn EVP_DigestFinal_ex(ctx: *mut EVP_MD_CTX, md: *mut c_uchar, size: *mut c_uint) -> c_int;
    pub fn EVP_DigestInit_ex2(
        ctx: *mut EVP_MD_CTX,
        md: *const EVP_MD,
        params: *const OSSL_PARAM,
    ) -> c_int;
    // Unlike EVP_DigestFinal_ex, the caller chooses the output length `len`
    // (SHAKE128/256).
    pub fn EVP_DigestFinalXOF(ctx: *mut EVP_MD_CTX, md: *mut c_uchar, len: usize) -> c_int;

    // EVP_PKEY
    pub fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    pub fn EVP_PKEY_get_bits(pkey: *const EVP_PKEY) -> c_int;
    pub fn EVP_PKEY_is_a(pkey: *const EVP_PKEY, name: *const c_char) -> c_int;
    pub fn EVP_PKEY_get_utf8_string_param(
        pkey: *const EVP_PKEY,
        key_name: *const c_char,
        buf: *mut c_char,
        max_buf_sz: usize,
        out_sz: *mut usize,
    ) -> c_int;
    pub fn EVP_PKEY_todata(
        pkey: *const EVP_PKEY,
        selection: c_int,
        params: *mut *mut OSSL_PARAM,
    ) -> c_int;
    pub fn EVP_PKEY_print_public(
        out: *mut BIO,
        pkey: *const EVP_PKEY,
        indent: c_int,
        pctx: *mut ASN1_PCTX,
    ) -> c_int;

    // Decoder (SubjectPublicKeyInfo DER -> EVP_PKEY)
    pub fn OSSL_DECODER_CTX_new_for_pkey(
        pkey: *mut *mut EVP_PKEY,
        input_type: *const c_char,
        input_structure: *const c_char,
        keytype: *const c_char,
        selection: c_int,
        libctx: *mut OSSL_LIB_CTX,
        propquery: *const c_char,
    ) -> *mut OSSL_DECODER_CTX;
    pub fn OSSL_DECODER_from_data(
        ctx: *mut OSSL_DECODER_CTX,
        pdata: *mut *const c_uchar,
        pdata_len: *mut usize,
    ) -> c_int;
    pub fn OSSL_DECODER_CTX_free(ctx: *mut OSSL_DECODER_CTX);

    // Constant-time compare
    pub fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int;

    // Secure cleanse
    pub fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
}

// Dispatch function pointer type aliases
use std::ffi::c_uchar as uc;

// Provider
pub type ProviderTeardownFn = unsafe extern "C" fn(*mut c_void);
pub type ProviderGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OSSL_PARAM;
pub type ProviderGetParamsFn = unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int;
pub type ProviderQueryFn =
    unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> *const OSSL_ALGORITHM;

// Keymgmt
pub type KeymgmtFreeFn = unsafe extern "C" fn(*mut c_void);
pub type KeymgmtHasFn = unsafe extern "C" fn(*const c_void, c_int) -> c_int;
pub type KeymgmtLoadFn = unsafe extern "C" fn(*const c_void, usize) -> *mut c_void;
pub type KeymgmtValidateFn = unsafe extern "C" fn(*const c_void, c_int, c_int) -> c_int;
pub type KeymgmtGetParamsFn = unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int;
pub type KeymgmtGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OSSL_PARAM;
pub type KeymgmtExportFn =
    unsafe extern "C" fn(*mut c_void, c_int, Option<OSSL_CALLBACK>, *mut c_void) -> c_int;
pub type KeymgmtExportTypesFn = unsafe extern "C" fn(c_int) -> *const OSSL_PARAM;
pub type KeymgmtQueryOpNameFn = unsafe extern "C" fn(c_int) -> *const c_char;

// Signature
pub type SigNewctxFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
pub type SigFreectxFn = unsafe extern "C" fn(*mut c_void);
pub type SigSignInitFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *const OSSL_PARAM) -> c_int;
pub type SigSignFn =
    unsafe extern "C" fn(*mut c_void, *mut uc, *mut usize, usize, *const uc, usize) -> c_int;
pub type SigDigestSignInitFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const OSSL_PARAM) -> c_int;
pub type SigDigestSignUpdateFn = unsafe extern "C" fn(*mut c_void, *const uc, usize) -> c_int;
pub type SigDigestSignFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut uc, *mut usize, usize) -> c_int;
pub type SigGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int;
pub type SigGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OSSL_PARAM;
pub type SigSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OSSL_PARAM) -> c_int;

// Store
pub type StoreOpenFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
pub type StoreSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OSSL_PARAM) -> c_int;
pub type StoreLoadFn = unsafe extern "C" fn(
    *mut c_void,
    Option<OSSL_CALLBACK>,
    *mut c_void,
    Option<OSSL_PASSPHRASE_CALLBACK>,
    *mut c_void,
) -> c_int;
pub type StoreEofFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub type StoreCloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;

// Decoder
pub type DecoderNewctxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
pub type DecoderFreectxFn = unsafe extern "C" fn(*mut c_void);
pub type DecoderDoesSelectionFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
pub type DecoderDecodeFn = unsafe extern "C" fn(
    *mut c_void,
    *mut OSSL_CORE_BIO,
    c_int,
    Option<OSSL_CALLBACK>,
    *mut c_void,
    Option<OSSL_PASSPHRASE_CALLBACK>,
    *mut c_void,
) -> c_int;

// Encoder
pub type EncoderNewctxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
pub type EncoderFreectxFn = unsafe extern "C" fn(*mut c_void);
pub type EncoderDoesSelectionFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
pub type EncoderEncodeFn = unsafe extern "C" fn(
    *mut c_void,
    *mut OSSL_CORE_BIO,
    *const c_void,
    *const OSSL_PARAM,
    c_int,
    Option<OSSL_PASSPHRASE_CALLBACK>,
    *mut c_void,
) -> c_int;
