use std::ffi::{CString, c_char, c_int, c_void};

use crate::common::{KeyAlg, KmsDigest, KmsKeyType, MlDsaLevel, pkey_from_der, raise, raise_error};
use crate::ctx::KmsKey;
use crate::ffi::{
    self, OSSL_ALGORITHM, OSSL_CALLBACK, OSSL_DISPATCH, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
    OSSL_KEYMGMT_SELECT_PUBLIC_KEY, OSSL_PARAM, OSSL_PARAM_INTEGER, OSSL_PARAM_OCTET_STRING,
    OSSL_PARAM_UNSIGNED_INTEGER, OSSL_PARAM_UTF8_STRING, PROV_R_FAILED_TO_GET_PARAMETER,
    PROV_R_INVALID_KEY, PROV_R_INVALID_STATE,
};
use crate::params::ParamsMut;
use std::sync::Arc;
use tracing::{debug, error};

/// `key` must be a live `KmsKey` from this keymgmt. OpenSSL frees each keydata
/// once.
unsafe extern "C" fn kms_keymgmt_free(key: *mut c_void) {
    if !key.is_null() {
        // SAFETY: keymgmt load made key with Arc::into_raw; per the doc comment it is
        // live and freed only once.
        unsafe { drop(Arc::from_raw(key as *const KmsKey)) };
    }
}

unsafe extern "C" fn kms_keymgmt_has(key: *const c_void, _selection: c_int) -> c_int {
    if key.is_null() {
        error!("keymgmt has: null key reference");
        raise(PROV_R_INVALID_KEY);
        return 0;
    }
    1
}

/// Shared load logic: check the reference and expected type; on success
/// return the same key, with one more `Arc` reference, as the keydata;
/// kms_keymgmt_free releases that reference.
///
/// # Safety
/// If `reference` is non-null and `reference_sz` is the size of a `*const KmsKey`,
/// `reference` must point to that many readable bytes holding null or a
/// `*const KmsKey` that our store loader or decoder made with `Arc::into_raw` and
/// still holds during this call. Otherwise `reference` is not read.
unsafe fn keymgmt_load_common(
    reference: *const c_void,
    reference_sz: usize,
    expected_type: KmsKeyType,
    expected_mldsa_level: Option<MlDsaLevel>,
) -> *mut c_void {
    let key: *const KmsKey =
        if reference.is_null() || reference_sz != std::mem::size_of::<*const KmsKey>() {
            std::ptr::null()
        } else {
            unsafe { (reference as *const *const KmsKey).read_unaligned() }
        };
    let Some(k) = (unsafe { KmsKey::arc_from_keydata(key as *const c_void) }) else {
        error!("keymgmt_load: null key reference or wrong reference size");
        raise_error(
            PROV_R_INVALID_KEY,
            "keymgmt_load: null key reference or wrong reference size",
        );
        return std::ptr::null_mut();
    };
    if k.kms_key_id.is_empty() {
        error!("keymgmt_load: incomplete key state (empty key id)");
        raise_error(
            PROV_R_INVALID_KEY,
            "keymgmt_load: incomplete key state (empty key id)",
        );
        return std::ptr::null_mut();
    }
    if k.alg.kind() != expected_type {
        error!(
            "keymgmt_load: key type mismatch (have {:?}, expected {:?})",
            k.alg.kind(),
            expected_type
        );
        raise_error(
            PROV_R_INVALID_KEY,
            &format!(
                "keymgmt_load: key type mismatch (have {:?}, expected {:?})",
                k.alg.kind(),
                expected_type
            ),
        );
        return std::ptr::null_mut();
    }
    if let (Some(want), KeyAlg::MlDsa(have)) = (expected_mldsa_level, k.alg)
        && have != want
    {
        error!(
            "keymgmt_load: ML-DSA level mismatch (have {}, expected {})",
            have.digits(),
            want.digits()
        );
        raise_error(
            PROV_R_INVALID_KEY,
            &format!(
                "keymgmt_load: ML-DSA level mismatch (have {}, expected {})",
                have.digits(),
                want.digits()
            ),
        );
        return std::ptr::null_mut();
    }

    debug!(
        "Loaded {:?} key: {}, size: {}",
        k.alg.kind(),
        k.kms_key_id,
        k.alg.bits()
    );
    Arc::into_raw(k) as *mut c_void
}

/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_rsa_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::Rsa, None) }
}
/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_ec_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::Ec, None) }
}
/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_ed25519_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::Ed25519, None) }
}
/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_mldsa44_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::MlDsa, Some(MlDsaLevel::L44)) }
}
/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_mldsa65_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::MlDsa, Some(MlDsaLevel::L65)) }
}
/// `r` and `sz` must meet keymgmt_load_common's # Safety.
unsafe extern "C" fn kms_mldsa87_keymgmt_load(r: *const c_void, sz: usize) -> *mut c_void {
    unsafe { keymgmt_load_common(r, sz, KmsKeyType::MlDsa, Some(MlDsaLevel::L87)) }
}

fn query_op_name(operation_id: c_int, name: &'static std::ffi::CStr) -> *const c_char {
    if operation_id == ffi::OSSL_OP_SIGNATURE {
        name.as_ptr()
    } else {
        std::ptr::null()
    }
}

unsafe extern "C" fn rsa_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"RSA")
}
unsafe extern "C" fn ec_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"ECDSA")
}
unsafe extern "C" fn ed25519_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"ED25519")
}
unsafe extern "C" fn mldsa44_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"ML-DSA-44")
}
unsafe extern "C" fn mldsa65_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"ML-DSA-65")
}
unsafe extern "C" fn mldsa87_query_op_name(op: c_int) -> *const c_char {
    query_op_name(op, c"ML-DSA-87")
}

fn get_security_bits(alg: KeyAlg) -> i32 {
    match alg {
        KeyAlg::Rsa(bits) => bits.security_bits(),
        KeyAlg::Ec(curve) => curve.security_bits(),
        KeyAlg::Ed25519 => 128,
        KeyAlg::MlDsa(MlDsaLevel::L44) => 128,
        KeyAlg::MlDsa(MlDsaLevel::L65) => 192,
        KeyAlg::MlDsa(MlDsaLevel::L87) => 256,
    }
}

fn get_max_sig_size(alg: KeyAlg) -> i32 {
    alg.max_sig_len() as i32
}

fn get_default_digest(alg: KeyAlg) -> &'static std::ffi::CStr {
    match alg {
        KeyAlg::Rsa(_) => c"SHA2-256",
        // KMS signs each EC key spec with one ECDSA digest, so it follows the curve.
        KeyAlg::Ec(curve) => match curve.digest() {
            KmsDigest::Sha256 => c"SHA2-256",
            KmsDigest::Sha384 => c"SHA2-384",
            KmsDigest::Sha512 => c"SHA2-512",
        },
        // Digestless
        KeyAlg::Ed25519 | KeyAlg::MlDsa(_) => c"UNDEF",
    }
}

/// `key` must be a live `KmsKey` from this keymgmt. `params` must be an
/// END-terminated OSSL_PARAM array, writable and valid for this call, that
/// nothing else uses during it.
unsafe extern "C" fn kms_keymgmt_get_params(key: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    debug!("keymgmt get_params called");
    let Some(kms_key) = (unsafe { KmsKey::from_keydata(key) }) else {
        error!("keymgmt get_params: null key reference");
        raise(PROV_R_INVALID_KEY);
        return 0;
    };

    let Some(mut params) = (unsafe { ParamsMut::from_raw(params) }) else {
        return 1;
    };

    if let Some(mut p) = params.find(c"bits")
        && !p.set_int(kms_key.alg.bits())
    {
        return 0;
    }

    if let Some(mut p) = params.find(c"security-bits")
        && !p.set_int(get_security_bits(kms_key.alg))
    {
        return 0;
    }

    if let Some(mut p) = params.find(c"max-size")
        && !p.set_int(get_max_sig_size(kms_key.alg))
    {
        return 0;
    }

    if let Some(mut p) = params.find(c"default-digest")
        && !p.set_utf8(get_default_digest(kms_key.alg))
    {
        return 0;
    }

    // Mandatory "no digest": OpenSSL's req, x509 and ca then ignore a requested digest.
    if matches!(kms_key.alg, KeyAlg::Ed25519 | KeyAlg::MlDsa(_))
        && let Some(mut p) = params.find(c"mandatory-digest")
        && !p.set_utf8(c"")
    {
        return 0;
    }

    if let KeyAlg::Ec(curve) = kms_key.alg
        && let Some(mut p) = params.find(c"group")
        && !p.set_utf8(curve.sec_cname())
    {
        return 0;
    }

    1
}

static KEYMGMT_GETTABLE_PARAMS: [OSSL_PARAM; 7] = [
    OSSL_PARAM::template(
        c"bits".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(
        c"security-bits".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(
        c"max-size".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(c"default-digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(c"mandatory-digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(c"group".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

unsafe extern "C" fn kms_keymgmt_gettable_params(_provctx: *mut c_void) -> *const OSSL_PARAM {
    debug!("keymgmt gettable_params called");
    KEYMGMT_GETTABLE_PARAMS.as_ptr()
}

/// Public key export via EVP_PKEY_todata on the parsed SPKI DER.
///
/// # Safety
/// `param_cb` and `cbarg` must be the pair OpenSSL passed to
/// `kms_keymgmt_export`; `cbarg` is passed back unchanged. `param_cb` must not
/// keep the params after it returns: they are freed then.
unsafe fn pubkey_export_via_todata(
    kms_key: &KmsKey,
    param_cb: OSSL_CALLBACK,
    cbarg: *mut c_void,
) -> c_int {
    if kms_key.kms_key_id.is_empty() {
        error!("keymgmt export (todata): empty key id");
        raise(PROV_R_INVALID_KEY);
        return 0;
    }
    debug!(
        "keymgmt export: public key via EVP_PKEY_todata for: {}",
        kms_key.kms_key_id
    );

    let Some(der) = kms_key.load_and_cache_spki_der() else {
        return 0;
    };

    let pc = kms_key.provctx();
    let Some(pkey) = pkey_from_der(&der, pc) else {
        error!("keymgmt export (todata): failed to parse SPKI DER");
        raise(PROV_R_INVALID_KEY);
        return 0;
    };

    if let Some(params) = pkey.todata_public() {
        unsafe { param_cb(params.as_ptr(), cbarg) }
    } else {
        error!("keymgmt export (todata): EVP_PKEY_todata returned no params");
        raise(PROV_R_FAILED_TO_GET_PARAMETER);
        0
    }
}

/// `keydata` must be a live `KmsKey` from this keymgmt. `param_cb` and `cbarg`
/// must be the callback and argument OpenSSL passes for this export, and
/// `param_cb` must not keep the params after it returns.
unsafe extern "C" fn kms_keymgmt_export(
    keydata: *mut c_void,
    selection: c_int,
    param_cb: Option<OSSL_CALLBACK>,
    cbarg: *mut c_void,
) -> c_int {
    let Some(kms_key) = (unsafe { KmsKey::from_keydata(keydata) }) else {
        error!("keymgmt export: null key reference");
        raise(PROV_R_INVALID_KEY);
        return 0;
    };
    let Some(param_cb) = param_cb else {
        error!("keymgmt export: null param callback");
        raise_error(PROV_R_INVALID_STATE, "keymgmt export: null param callback");
        return 0;
    };

    if selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY != 0 {
        // This emits ONLY the key reference (the ARN).
        debug!(
            "Exporting KMS key reference (ARN only) for: {}",
            kms_key.kms_key_id
        );

        // OSSL_PARAM wants non-const pointers; keep owned buffers alive
        // through the callback.
        let key_id = CString::new(kms_key.kms_key_id.as_str()).unwrap_or_default();
        let key_id_len = key_id.as_bytes().len();

        // Only the key reference, even if the public key is also selected. The
        // public key is exported when only PUBLIC_KEY is selected.
        let params = [
            ffi::param_construct_utf8_string(
                c"kms-key-id".as_ptr(),
                key_id.as_ptr() as *mut c_char,
                key_id_len,
            ),
            OSSL_PARAM::END,
        ];

        return unsafe { param_cb(params.as_ptr(), cbarg) };
    }

    unsafe { pubkey_export_via_todata(kms_key, param_cb, cbarg) }
}

static KMS_PRIV_EXPORT_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"kms-key-id".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

static RSA_PUB_EXPORT_PARAMS: [OSSL_PARAM; 3] = [
    OSSL_PARAM::template(c"n".as_ptr(), OSSL_PARAM_UNSIGNED_INTEGER, 0),
    OSSL_PARAM::template(c"e".as_ptr(), OSSL_PARAM_UNSIGNED_INTEGER, 0),
    OSSL_PARAM::END,
];

static EC_PUB_EXPORT_PARAMS: [OSSL_PARAM; 3] = [
    OSSL_PARAM::template(c"group".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(c"pub".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::END,
];

static RAW_PUB_EXPORT_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"pub".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::END,
];

static EMPTY_EXPORT_PARAMS: [OSSL_PARAM; 1] = [OSSL_PARAM::END];

fn export_types_common(selection: c_int, pub_table: &'static [OSSL_PARAM]) -> *const OSSL_PARAM {
    if selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY != 0 {
        return KMS_PRIV_EXPORT_PARAMS.as_ptr();
    }
    if selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY != 0 {
        return pub_table.as_ptr();
    }
    EMPTY_EXPORT_PARAMS.as_ptr()
}

unsafe extern "C" fn rsa_export_types(selection: c_int) -> *const OSSL_PARAM {
    export_types_common(selection, &RSA_PUB_EXPORT_PARAMS)
}
unsafe extern "C" fn ec_export_types(selection: c_int) -> *const OSSL_PARAM {
    export_types_common(selection, &EC_PUB_EXPORT_PARAMS)
}
unsafe extern "C" fn raw_export_types(selection: c_int) -> *const OSSL_PARAM {
    export_types_common(selection, &RAW_PUB_EXPORT_PARAMS)
}

// Validate: fetch public key from KMS and compare against the embedded key.
// One GetPublicKey API call; the PEM path (embedded spki_der) enables tamper
// detection, the ARN path only verifies KMS accessibility via store loader.
/// `keydata` must be a live `KmsKey` from this keymgmt.
unsafe extern "C" fn kms_keymgmt_validate(
    keydata: *const c_void,
    selection: c_int,
    _checktype: c_int,
) -> c_int {
    let Some(key) = (unsafe { KmsKey::from_keydata(keydata) }) else {
        error!("keymgmt validate: null key reference");
        raise(PROV_R_INVALID_KEY);
        return 0;
    };
    if key.kms_key_id.is_empty() {
        error!("keymgmt validate: empty key id");
        raise(PROV_R_INVALID_KEY);
        return 0;
    }

    // Nothing meaningful to check unless key components were selected.
    if selection & (OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0 {
        debug!("validate: selection {selection:#x} does not include key components, skipping");
        return 1;
    }

    let embedded = key.cached_spki_der();
    if embedded.is_empty() {
        // ARN-loaded key: no embedded public key to compare. The store
        // loader already validated KMS accessibility via DescribeKey.
        debug!(
            "validate: no embedded public key to compare (ARN-loaded key): {}",
            key.kms_key_id
        );
        return 1;
    }

    // PEM path: fetch the key from KMS to check it matches the PEM.
    debug!("validate: calling GetPublicKey for {}", key.kms_key_id);
    let Some(kms_der) = key.fetch_spki_der_fresh() else {
        return 0;
    };

    // SAFETY: both buffers are kms_der.len() bytes (lengths checked equal first).
    let mismatch = kms_der.len() != embedded.len()
        || unsafe {
            ffi::CRYPTO_memcmp(
                kms_der.as_ptr() as *const c_void,
                embedded.as_ptr() as *const c_void,
                kms_der.len(),
            )
        } != 0;

    if mismatch {
        error!(
            "validate: embedded public key does NOT match KMS key {}. The key reference file \
             may have been tampered with or generated from a different KMS key.",
            key.kms_key_id
        );
        raise_error(
            PROV_R_INVALID_KEY,
            &format!(
                "Public key mismatch: embedded key does not match KMS key {}",
                key.kms_key_id
            ),
        );
        return 0;
    }

    debug!(
        "validate: the embedded public key matches KMS key {}",
        key.kms_key_id
    );
    1
}

macro_rules! keymgmt_dispatch {
    ($name:ident, $load_fn:ident, $export_types_fn:ident, $query_op_fn:ident) => {
        static $name: [OSSL_DISPATCH; 10] = [
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_FREE,
                kms_keymgmt_free as ffi::KeymgmtFreeFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_HAS,
                kms_keymgmt_has as ffi::KeymgmtHasFn
            ),
            dispatch_entry!(ffi::OSSL_FUNC_KEYMGMT_LOAD, $load_fn as ffi::KeymgmtLoadFn),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_VALIDATE,
                kms_keymgmt_validate as ffi::KeymgmtValidateFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_GET_PARAMS,
                kms_keymgmt_get_params as ffi::KeymgmtGetParamsFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
                kms_keymgmt_gettable_params as ffi::KeymgmtGettableParamsFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_EXPORT,
                kms_keymgmt_export as ffi::KeymgmtExportFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_EXPORT_TYPES,
                $export_types_fn as ffi::KeymgmtExportTypesFn
            ),
            dispatch_entry!(
                ffi::OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
                $query_op_fn as ffi::KeymgmtQueryOpNameFn
            ),
            OSSL_DISPATCH::END,
        ];
    };
}

keymgmt_dispatch!(
    KEYMGMT_RSA,
    kms_rsa_keymgmt_load,
    rsa_export_types,
    rsa_query_op_name
);
keymgmt_dispatch!(
    KEYMGMT_EC,
    kms_ec_keymgmt_load,
    ec_export_types,
    ec_query_op_name
);
keymgmt_dispatch!(
    KEYMGMT_ED25519,
    kms_ed25519_keymgmt_load,
    raw_export_types,
    ed25519_query_op_name
);
keymgmt_dispatch!(
    KEYMGMT_MLDSA44,
    kms_mldsa44_keymgmt_load,
    raw_export_types,
    mldsa44_query_op_name
);
keymgmt_dispatch!(
    KEYMGMT_MLDSA65,
    kms_mldsa65_keymgmt_load,
    raw_export_types,
    mldsa65_query_op_name
);
keymgmt_dispatch!(
    KEYMGMT_MLDSA87,
    kms_mldsa87_keymgmt_load,
    raw_export_types,
    mldsa87_query_op_name
);

pub static KEYMGMTS: [OSSL_ALGORITHM; 7] = [
    OSSL_ALGORITHM {
        algorithm_names: c"RSA".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_RSA.as_ptr(),
        algorithm_description: c"KMS RSA key management".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"EC".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_EC.as_ptr(),
        algorithm_description: c"KMS EC key management".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ED25519".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_ED25519.as_ptr(),
        algorithm_description: c"KMS ED25519 key management".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-44:MLDSA44:id-ml-dsa-44:2.16.840.1.101.3.4.3.17".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_MLDSA44.as_ptr(),
        algorithm_description: c"KMS ML-DSA-44 key management".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-65:MLDSA65:id-ml-dsa-65:2.16.840.1.101.3.4.3.18".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_MLDSA65.as_ptr(),
        algorithm_description: c"KMS ML-DSA-65 key management".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-87:MLDSA87:id-ml-dsa-87:2.16.840.1.101.3.4.3.19".as_ptr(),
        property_definition: c"provider=kmssigner".as_ptr(),
        implementation: KEYMGMT_MLDSA87.as_ptr(),
        algorithm_description: c"KMS ML-DSA-87 key management".as_ptr(),
    },
    OSSL_ALGORITHM::END,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{EcCurve, RsaBits};

    #[test]
    fn security_bits_match_openssl_defaults() {
        assert_eq!(get_security_bits(KeyAlg::Rsa(RsaBits::Rsa2048)), 112);
        assert_eq!(get_security_bits(KeyAlg::Rsa(RsaBits::Rsa3072)), 128);
        assert_eq!(get_security_bits(KeyAlg::Rsa(RsaBits::Rsa4096)), 152);
        assert_eq!(get_security_bits(KeyAlg::Ec(EcCurve::P256)), 128);
        assert_eq!(get_security_bits(KeyAlg::Ec(EcCurve::Secp256k1)), 128);
        assert_eq!(get_security_bits(KeyAlg::Ec(EcCurve::P384)), 192);
        assert_eq!(get_security_bits(KeyAlg::Ec(EcCurve::P521)), 256);
        assert_eq!(get_security_bits(KeyAlg::Ed25519), 128);
        assert_eq!(get_security_bits(KeyAlg::MlDsa(MlDsaLevel::L44)), 128);
        assert_eq!(get_security_bits(KeyAlg::MlDsa(MlDsaLevel::L65)), 192);
        assert_eq!(get_security_bits(KeyAlg::MlDsa(MlDsaLevel::L87)), 256);
    }

    #[test]
    fn max_sig_sizes() {
        assert_eq!(get_max_sig_size(KeyAlg::Rsa(RsaBits::Rsa2048)), 256);
        assert_eq!(get_max_sig_size(KeyAlg::Rsa(RsaBits::Rsa4096)), 512);
        assert_eq!(get_max_sig_size(KeyAlg::Ec(EcCurve::P256)), 72);
        assert_eq!(get_max_sig_size(KeyAlg::Ec(EcCurve::P521)), 139);
        assert_eq!(get_max_sig_size(KeyAlg::Ed25519), 64);
        assert_eq!(get_max_sig_size(KeyAlg::MlDsa(MlDsaLevel::L44)), 2420);
        assert_eq!(get_max_sig_size(KeyAlg::MlDsa(MlDsaLevel::L87)), 4627);
    }

    #[test]
    fn default_digests() {
        assert_eq!(
            get_default_digest(KeyAlg::Rsa(RsaBits::Rsa2048)),
            c"SHA2-256"
        );
        assert_eq!(get_default_digest(KeyAlg::Ec(EcCurve::P256)), c"SHA2-256");
        assert_eq!(
            get_default_digest(KeyAlg::Ec(EcCurve::Secp256k1)),
            c"SHA2-256"
        );
        assert_eq!(get_default_digest(KeyAlg::Ec(EcCurve::P384)), c"SHA2-384");
        assert_eq!(get_default_digest(KeyAlg::Ec(EcCurve::P521)), c"SHA2-512");
        assert_eq!(get_default_digest(KeyAlg::Ed25519), c"UNDEF");
        assert_eq!(get_default_digest(KeyAlg::MlDsa(MlDsaLevel::L65)), c"UNDEF");
    }

    #[test]
    fn keymgmt_has_honors_contract() {
        use crate::ctx::KmsKey;
        use crate::ffi::{OSSL_KEYMGMT_SELECT_ALL, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS};
        use std::ffi::c_void;

        // A valid KMS key: non-empty id. The provider context has a null
        // libctx (has() never touches it). spki_der starts empty.
        let prov = Arc::new(unsafe {
            crate::ctx::KmsProvCtx::new(crate::kms::KmsClient::new(), std::ptr::null_mut())
        });
        let key = KmsKey::new(
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
                .to_string(),
            KeyAlg::Rsa(RsaBits::Rsa2048),
            prov,
            Vec::new(),
        );
        let kp = &key as *const KmsKey as *const c_void;

        unsafe {
            assert_eq!(kms_keymgmt_has(kp, OSSL_KEYMGMT_SELECT_PRIVATE_KEY), 1);
            assert_eq!(kms_keymgmt_has(kp, OSSL_KEYMGMT_SELECT_PUBLIC_KEY), 1);
            assert_eq!(
                kms_keymgmt_has(
                    kp,
                    OSSL_KEYMGMT_SELECT_PRIVATE_KEY | OSSL_KEYMGMT_SELECT_PUBLIC_KEY
                ),
                1
            );
            assert_eq!(
                kms_keymgmt_has(kp, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS),
                1
            );
            assert_eq!(kms_keymgmt_has(kp, OSSL_KEYMGMT_SELECT_ALL), 1);
            assert_eq!(kms_keymgmt_has(kp, 0), 1);

            // Null keydata -> 0.
            assert_eq!(
                kms_keymgmt_has(std::ptr::null(), OSSL_KEYMGMT_SELECT_ALL),
                0
            );
        }
    }
}
