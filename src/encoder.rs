//! KMS Key Reference PEM encoder + text encoder.
//!
//! Two encoder families over the same key object:
//!
//! - PEM (`output=pem`, `structure=PrivateKeyInfo`): encodes a KMS key
//!   reference to the custom "KMS KEY" PEM format (base64 of the DER
//!   KmsKeyReference { version, keyArn, publicKey SPKI }; see asn1.rs).
//!   Triggered by:
//!   `openssl pkey -in 'arn:...' -provider kmssigner -out key.pem`
//! - Text (`output=text`): human-readable dump - key type, ARN, and the public
//!   key pretty-printed via `EVP_PKEY_print_public` (the SPKI is decoded through
//!   the provider's child libctx). Triggered by:
//!   `openssl pkey -in key.pem -provider kmssigner -provider default -text -noout`

use std::ffi::{c_int, c_long, c_void};

use crate::asn1::{KMS_KEY_REF_VERSION, encode_current};
use crate::common::{
    Bio, KMS_PEM_LABEL, KeyAlg, key_type_to_ossl_name, pkey_from_der, raise_error,
};
use crate::ctx::{KmsKey, KmsProvCtx};
use crate::ffi::{
    self, OSSL_ALGORITHM, OSSL_CORE_BIO, OSSL_DISPATCH, OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
    OSSL_PARAM, OSSL_PASSPHRASE_CALLBACK, PROV_R_FAILED_TO_GET_PARAMETER, PROV_R_INVALID_KEY,
    PROV_R_INVALID_STATE,
};
use tracing::{debug, error};

/// `newctx` returns `provctx` itself and `freectx` does nothing: there is no
/// per-operation state.
unsafe extern "C" fn kms_encoder_newctx(provctx: *mut c_void) -> *mut c_void {
    provctx
}

unsafe extern "C" fn kms_encoder_freectx(_vctx: *mut c_void) {}

/// KMS keys are private key references: accept any selection that includes
/// the private key bit; other non-zero selections return 0.
unsafe extern "C" fn kms_encoder_does_selection(_provctx: *mut c_void, selection: c_int) -> c_int {
    // selection == 0 has no bits set; we accept it (treat it as a guess).
    let supported = if selection == 0 {
        1
    } else {
        (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY != 0) as c_int
    };
    debug!("encoder does_selection: selection={selection:#x} -> {supported}");
    supported
}

/// Write all bytes to a BIO; false on failure or a null BIO.
fn bio_write_all(bio: &Bio, data: &[u8]) -> bool {
    if bio.as_ptr().is_null() {
        return false;
    }
    let mut off = 0usize;
    while off < data.len() {
        let mut written: usize = 0;
        let ok = unsafe {
            ffi::BIO_write_ex(
                bio.as_ptr(),
                data[off..].as_ptr() as *const c_void,
                data.len() - off,
                &mut written,
            )
        };
        if ok == 0 || written == 0 {
            return false;
        }
        off += written;
    }
    true
}

// PEM ENCODER: KmsKey -> "KMS KEY" PEM
/// `vctx` must be this provider's provctx (from kms_encoder_newctx). `cout`
/// must be the core BIO OpenSSL passes for this call. `key` must be a live
/// `KmsKey` from this keymgmt.
unsafe extern "C" fn kms_pem_encoder_encode(
    vctx: *mut c_void,
    cout: *mut OSSL_CORE_BIO,
    key: *const c_void,
    _key_abstract: *const OSSL_PARAM,
    _selection: c_int,
    _pw_cb: Option<OSSL_PASSPHRASE_CALLBACK>,
    _pw_cbarg: *mut c_void,
) -> c_int {
    let Some(provctx) = (unsafe { KmsProvCtx::arc_from_raw(vctx) }) else {
        error!("PEM encoder: null provctx");
        raise_error(PROV_R_INVALID_STATE, "PEM encoder: null provider context");
        return 0;
    };
    let Some(kms_key) = (unsafe { KmsKey::from_keydata(key) }) else {
        error!("PEM encoder: null key");
        raise_error(PROV_R_INVALID_KEY, "no KMS key ARN available for encoding");
        return 0;
    };
    if kms_key.kms_key_id.is_empty() {
        error!("PEM encoder: empty KMS key ARN");
        raise_error(PROV_R_INVALID_KEY, "no KMS key ARN available for encoding");
        return 0;
    }

    debug!("Encoder: encoding key {}", kms_key.kms_key_id);

    // SPKI DER via shared helper
    let Some(der) = kms_key.load_and_cache_spki_der() else {
        error!("PEM encoder: failed to get SPKI DER");
        raise_error(
            PROV_R_FAILED_TO_GET_PARAMETER,
            "failed to get SPKI DER for encoding",
        );
        return 0;
    };

    // Build PEM body: DER of KmsKeyReference
    let body = encode_current(&kms_key.kms_key_id, &der);

    let out_bio = unsafe { ffi::BIO_new_from_core_bio(provctx.libctx(), cout) };
    if out_bio.is_null() {
        error!("PEM encoder: BIO_new_from_core_bio failed");
        raise_error(
            ffi::ERR_R_INTERNAL_ERROR,
            "PEM encoder: failed to create BIO",
        );
        return 0;
    }
    let out_bio = unsafe { Bio::from_raw(out_bio) };

    let ret = unsafe {
        ffi::PEM_write_bio(
            out_bio.as_ptr(),
            KMS_PEM_LABEL.as_ptr(), // "KMS KEY"
            std::ptr::null(),       // null as we don't use header
            body.as_ptr(),
            body.len() as c_long,
        )
    };

    debug!("Encoder: {}", if ret != 0 { "success" } else { "failed" });
    (ret != 0) as c_int
}

// TEXT ENCODER: KmsKey -> human-readable text (for -text -noout)
/// `vctx` must be this provider's provctx (from kms_encoder_newctx). `cout`
/// must be the core BIO OpenSSL passes for this call. `key` must be a live
/// `KmsKey` from this keymgmt.
unsafe extern "C" fn kms_text_encoder_encode(
    vctx: *mut c_void,
    cout: *mut OSSL_CORE_BIO,
    key: *const c_void,
    _key_abstract: *const OSSL_PARAM,
    _selection: c_int,
    _pw_cb: Option<OSSL_PASSPHRASE_CALLBACK>,
    _pw_cbarg: *mut c_void,
) -> c_int {
    let Some(provctx) = (unsafe { KmsProvCtx::arc_from_raw(vctx) }) else {
        error!("text encoder: null provctx");
        raise_error(PROV_R_INVALID_STATE, "text encoder: null provider context");
        return 0;
    };
    let Some(kms_key) = (unsafe { KmsKey::from_keydata(key) }) else {
        error!("text encoder: null key");
        raise_error(PROV_R_INVALID_KEY, "text encoder: null key");
        return 0;
    };
    if kms_key.kms_key_id.is_empty() {
        error!("text encoder: key has no ARN (empty key id)");
        raise_error(PROV_R_INVALID_KEY, "text encoder: key has no ARN");
        return 0;
    }

    let type_name = key_type_to_ossl_name(kms_key.alg);

    // Get and parse the SPKI before writing anything, so a failure leaves no
    // partial output.
    let Some(der) = kms_key.load_and_cache_spki_der() else {
        error!("text encoder: failed to get SPKI DER");
        raise_error(
            PROV_R_FAILED_TO_GET_PARAMETER,
            "failed to get SPKI DER for text encoding",
        );
        return 0;
    };
    let Some(pkey) = pkey_from_der(&der, &provctx) else {
        error!("text encoder: failed to parse SPKI DER");
        raise_error(
            PROV_R_FAILED_TO_GET_PARAMETER,
            "text encoder: failed to parse SPKI DER",
        );
        return 0;
    };

    let out = unsafe { ffi::BIO_new_from_core_bio(provctx.libctx(), cout) };
    if out.is_null() {
        error!("text encoder: BIO_new_from_core_bio failed");
        raise_error(
            ffi::ERR_R_INTERNAL_ERROR,
            "text encoder: failed to create BIO",
        );
        return 0;
    }
    let out = unsafe { Bio::from_raw(out) };

    // RSA/EC headers show "<N> bit", as OpenSSL's -text does. Ed25519 and ML-DSA omit it.
    let omit_bits = matches!(kms_key.alg, KeyAlg::MlDsa(_) | KeyAlg::Ed25519);
    let header = if omit_bits {
        format!(
            "KMS Key Reference ({})\nVersion: {}\nARN: {}\n",
            type_name.to_string_lossy(),
            KMS_KEY_REF_VERSION,
            kms_key.kms_key_id
        )
    } else {
        format!(
            "KMS Key Reference ({}, {} bit)\nVersion: {}\nARN: {}\n",
            type_name.to_string_lossy(),
            kms_key.alg.bits(),
            KMS_KEY_REF_VERSION,
            kms_key.kms_key_id
        )
    };
    if !bio_write_all(&out, header.as_bytes()) {
        error!("text encoder: failed to write header to BIO");
        raise_error(ffi::ERR_R_INTERNAL_ERROR, "text encoder output failed");
        return 0;
    }

    let ok = bio_write_all(&out, b"Public Key:\n") && pkey.print_public(&out, 2);
    if !ok {
        error!("text encoder: failed to write public key to BIO");
        raise_error(ffi::ERR_R_INTERNAL_ERROR, "text encoder output failed");
        return 0;
    }
    1
}

static KMS_PEM_ENCODER_FUNCTIONS: [OSSL_DISPATCH; 5] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_NEWCTX,
        kms_encoder_newctx as ffi::EncoderNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_FREECTX,
        kms_encoder_freectx as ffi::EncoderFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_DOES_SELECTION,
        kms_encoder_does_selection as ffi::EncoderDoesSelectionFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_ENCODE,
        kms_pem_encoder_encode as ffi::EncoderEncodeFn
    ),
    OSSL_DISPATCH::END,
];

static KMS_TEXT_ENCODER_FUNCTIONS: [OSSL_DISPATCH; 5] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_NEWCTX,
        kms_encoder_newctx as ffi::EncoderNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_FREECTX,
        kms_encoder_freectx as ffi::EncoderFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_DOES_SELECTION,
        kms_encoder_does_selection as ffi::EncoderDoesSelectionFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_ENCODER_ENCODE,
        kms_text_encoder_encode as ffi::EncoderEncodeFn
    ),
    OSSL_DISPATCH::END,
];

// `pkey -out` asks for PrivateKeyInfo, so the KMS KEY PEM encoder registers
// under that structure.
macro_rules! pem_encoder_alg {
    ($names:expr) => {
        OSSL_ALGORITHM {
            algorithm_names: $names.as_ptr(),
            property_definition: c"provider=kmssigner,output=pem,structure=PrivateKeyInfo".as_ptr(),
            implementation: KMS_PEM_ENCODER_FUNCTIONS.as_ptr(),
            algorithm_description: c"KMS KEY PEM encoder".as_ptr(),
        }
    };
}

macro_rules! text_encoder_alg {
    ($names:expr) => {
        OSSL_ALGORITHM {
            algorithm_names: $names.as_ptr(),
            property_definition: c"provider=kmssigner,output=text".as_ptr(),
            implementation: KMS_TEXT_ENCODER_FUNCTIONS.as_ptr(),
            algorithm_description: c"KMS KEY text encoder".as_ptr(),
        }
    };
}

pub static KMS_ENCODERS: [OSSL_ALGORITHM; 13] = [
    // Private key PEM (KMS KEY format)
    pem_encoder_alg!(c"RSA:rsaEncryption"),
    pem_encoder_alg!(c"EC:id-ecPublicKey"),
    pem_encoder_alg!(c"ED25519"),
    pem_encoder_alg!(c"ML-DSA-44:MLDSA44:id-ml-dsa-44:2.16.840.1.101.3.4.3.17"),
    pem_encoder_alg!(c"ML-DSA-65:MLDSA65:id-ml-dsa-65:2.16.840.1.101.3.4.3.18"),
    pem_encoder_alg!(c"ML-DSA-87:MLDSA87:id-ml-dsa-87:2.16.840.1.101.3.4.3.19"),
    // Text output (for -text -noout)
    text_encoder_alg!(c"RSA:rsaEncryption"),
    text_encoder_alg!(c"EC:id-ecPublicKey"),
    text_encoder_alg!(c"ED25519"),
    text_encoder_alg!(c"ML-DSA-44:MLDSA44:id-ml-dsa-44:2.16.840.1.101.3.4.3.17"),
    text_encoder_alg!(c"ML-DSA-65:MLDSA65:id-ml-dsa-65:2.16.840.1.101.3.4.3.18"),
    text_encoder_alg!(c"ML-DSA-87:MLDSA87:id-ml-dsa-87:2.16.840.1.101.3.4.3.19"),
    OSSL_ALGORITHM::END,
];
