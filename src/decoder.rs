//! KMS Key Reference PEM decoder.
//!
//! Decodes the custom "KMS KEY" PEM:
//!
//! Two-stage decoder chain:
//!   Stage 1: "DER" decoder (input=pem) reads the PEM, strips the armor, and
//!            passes the decoded body on with structure=KMSKEY.
//!   Stage 2: Per-algorithm decoders (input=der, structure=KMSKEY) parse the
//!            body as the DER KmsKeyReference.

use std::ffi::{c_char, c_int, c_long, c_uchar, c_void};

use crate::asn1::{SUPPORTED_KMS_KEY_REF_VERSIONS, decode_kms_key_reference};
use crate::common::{
    Bio, EcCurve, KMS_PEM_LABEL, KeyAlg, MlDsaLevel, OpensslBuf, RsaBits, cstr_to_str,
    key_type_to_ossl_name, pkey_from_der, raise_error, validate_kms_arn_format,
};
use crate::ctx::{KmsKey, KmsProvCtx};
use crate::ffi::{
    self, OSSL_ALGORITHM, OSSL_CALLBACK, OSSL_CORE_BIO, OSSL_DISPATCH, OSSL_KEYMGMT_SELECT_ALL,
    OSSL_PARAM, OSSL_PASSPHRASE_CALLBACK, PROV_R_BAD_ENCODING, PROV_R_INVALID_INPUT_LENGTH,
    PROV_R_INVALID_KEY, PROV_R_INVALID_STATE,
};
use std::sync::Arc;
use tracing::{debug, error};

pub const KMS_DATA_STRUCTURE: &std::ffi::CStr = c"KMSKEY";

/// `newctx` returns `provctx` itself and `freectx` does nothing: there is no
/// per-operation state.
unsafe extern "C" fn kms_decoder_newctx(provctx: *mut c_void) -> *mut c_void {
    provctx
}

unsafe extern "C" fn kms_decoder_freectx(_vctx: *mut c_void) {}

// PEM DECODER (stage 1): "KMS KEY" PEM -> DER
/// `vctx` must be this provider's provctx (from kms_decoder_newctx). `cin`
/// must be the core BIO OpenSSL passes for this call. `data_cb` and
/// `data_cbarg` must be the pair OpenSSL passes for this call; `data_cb` must
/// use the params only during the call: not change their data, and not keep
/// it after it returns.
unsafe extern "C" fn kms_pem_decoder_decode(
    vctx: *mut c_void,
    cin: *mut OSSL_CORE_BIO,
    _selection: c_int,
    data_cb: Option<OSSL_CALLBACK>,
    data_cbarg: *mut c_void,
    _pw_cb: Option<OSSL_PASSPHRASE_CALLBACK>,
    _pw_cbarg: *mut c_void,
) -> c_int {
    let Some(provctx) = (unsafe { KmsProvCtx::arc_from_raw(vctx) }) else {
        error!("PEM->DER decoder: null provctx");
        raise_error(PROV_R_INVALID_STATE, "PEM->DER decoder: null provctx");
        return 0;
    };
    let Some(data_cb) = data_cb else {
        error!("PEM->DER decoder: null data callback");
        raise_error(PROV_R_INVALID_STATE, "PEM->DER decoder: null data callback");
        return 0;
    };

    debug!("PEM->DER decoder (stage 1) called");
    let bin = unsafe { ffi::BIO_new_from_core_bio(provctx.libctx(), cin) };
    if bin.is_null() {
        error!("PEM->DER decoder: BIO_new_from_core_bio failed");
        raise_error(
            ffi::ERR_R_INTERNAL_ERROR,
            "PEM->DER decoder: failed to create BIO",
        );
        return 0;
    }
    let bin = unsafe { Bio::from_raw(bin) };

    let mut pem_name: *mut c_char = std::ptr::null_mut();
    let mut pem_header: *mut c_char = std::ptr::null_mut();
    let mut der_data: *mut c_uchar = std::ptr::null_mut();
    let mut der_len: c_long = 0;

    let ret = unsafe {
        ffi::PEM_read_bio(
            bin.as_ptr(),
            &mut pem_name,
            &mut pem_header,
            &mut der_data,
            &mut der_len,
        )
    };
    if ret != 1 {
        debug!("PEM->DER decoder: PEM_read_bio failed - declining");
        return 1;
    }
    // SAFETY: PEM_read(3): the name, header and data pointers "are allocated
    // via OPENSSL_malloc() and should be freed by the caller via
    // OPENSSL_free()". The read succeeded (checked above); nothing else frees
    // them.
    let (pem_name, _pem_header, der_data) = unsafe {
        (
            OpensslBuf::from_raw(pem_name),
            // Unused; held only so Drop frees the header.
            OpensslBuf::from_raw(pem_header),
            OpensslBuf::from_raw(der_data),
        )
    };

    // SAFETY: pem_name is non-null (checked first in this expression) and OpenSSL
    // NUL-terminates the name. A NUL inside the name only makes the string
    // shorter, so the read stays inside the buffer.
    let is_kms_label = !pem_name.as_ptr().is_null()
        && unsafe { std::ffi::CStr::from_ptr(pem_name.as_ptr()) } == KMS_PEM_LABEL;

    // Not a "KMS KEY" block: decline so another decoder can try.
    if !is_kms_label {
        debug!(
            "PEM->DER decoder: declined (not a KMS KEY block; label={:?}) - returning \
             empty-handed, not an error",
            unsafe { cstr_to_str(pem_name.as_ptr()) }
        );
        return 1;
    }

    debug!("PEM->DER decoder: found KMS KEY, body length={der_len}");

    // With the default allocator PEM_read_bio already fails on an empty body,
    // so this only guards the slice below. Any other bad body under the
    // "KMS KEY" label is our error: stop with 0 (stage 2 would just decline
    // it).
    if der_len <= 0 || der_data.as_ptr().is_null() {
        error!("PEM->DER decoder: empty KMS KEY PEM body");
        raise_error(PROV_R_BAD_ENCODING, "empty KMS KEY PEM body");
        return 0;
    }
    if der_len as usize > MAX_PEM_BODY {
        error!("PEM->DER decoder: PEM body too large (> {MAX_PEM_BODY} bytes)");
        raise_error(
            PROV_R_INVALID_INPUT_LENGTH,
            &format!("KMS KEY PEM body exceeds {MAX_PEM_BODY} bytes"),
        );
        return 0;
    }
    {
        // SAFETY: der_data is non-null and 0 < der_len <= MAX_PEM_BODY (checked above).
        // PEM_read(3): "the base64-decoded content and its length are returned via
        // data and len respectively". This function owns the buffer until Drop.
        let body = unsafe { std::slice::from_raw_parts(der_data.as_ptr(), der_len as usize) };
        if decode_kms_key_reference(body).is_none() {
            error!("PEM->DER decoder: body is not a valid DER KmsKeyReference");
            raise_error(
                PROV_R_BAD_ENCODING,
                "KMS KEY PEM body is not a valid DER KmsKeyReference",
            );
            return 0;
        }
    }

    let params = [
        ffi::param_construct_octet_string(
            c"data".as_ptr(),
            der_data.as_ptr() as *mut c_void,
            der_len as usize,
        ),
        ffi::param_construct_utf8_string(
            c"data-structure".as_ptr(),
            KMS_DATA_STRUCTURE.as_ptr() as *mut c_char,
            KMS_DATA_STRUCTURE.to_bytes().len(),
        ),
        OSSL_PARAM::END,
    ];

    unsafe { data_cb(params.as_ptr(), data_cbarg) }
}

static KMS_PEM_DECODER_FUNCTIONS: [OSSL_DISPATCH; 4] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_NEWCTX,
        kms_decoder_newctx as ffi::DecoderNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_FREECTX,
        kms_decoder_freectx as ffi::DecoderFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_DECODE,
        kms_pem_decoder_decode as ffi::DecoderDecodeFn
    ),
    OSSL_DISPATCH::END,
];

unsafe extern "C" fn kms_der_decoder_does_selection(
    _provctx: *mut c_void,
    selection: c_int,
) -> c_int {
    // Selection 0 leaves it to the decoder to work out the key contents from
    // the input; decode does that from the DER KmsKeyReference, so accept it.
    let supported = (selection == 0 || selection & OSSL_KEYMGMT_SELECT_ALL != 0) as c_int;
    debug!("decoder does_selection: selection={selection:#x} -> {supported}");
    supported
}

/// Detect the key algorithm (type, size, curve or level) of a
/// SubjectPublicKeyInfo DER blob. On failure, returns the reason (not raised).
fn detect_key_type_from_der(der: &[u8], provctx: &KmsProvCtx) -> Result<KeyAlg, String> {
    let Some(pkey) = pkey_from_der(der, provctx) else {
        return Err("could not determine key type from embedded public key".into());
    };
    let bits = pkey.bits();
    let is_a = |name: &'static std::ffi::CStr| pkey.is_a(name);

    if is_a(c"RSA") {
        let Some(rsa_bits) = RsaBits::from_bits(bits) else {
            return Err(format!(
                "unsupported RSA key size {bits} in embedded public key"
            ));
        };
        return Ok(KeyAlg::Rsa(rsa_bits));
    }
    if is_a(c"EC") {
        let mut buf = [0u8; 64];
        let Some(name) = pkey.utf8_param(c"group", &mut buf) else {
            return Err("EC embedded public key has no named curve".into());
        };
        let Some(curve) = EcCurve::from_name(name) else {
            return Err(format!(
                "unsupported EC curve {name} in embedded public key"
            ));
        };
        return Ok(KeyAlg::Ec(curve));
    }
    if is_a(key_type_to_ossl_name(KeyAlg::Ed25519)) {
        if bits != KeyAlg::Ed25519.bits() {
            return Err(format!(
                "unexpected ED25519 key size {bits} in embedded public key"
            ));
        }
        return Ok(KeyAlg::Ed25519);
    }
    for level in MlDsaLevel::ALL {
        let alg = KeyAlg::MlDsa(level);
        if is_a(key_type_to_ossl_name(alg)) {
            if bits != level.pub_key_bits() {
                return Err(format!(
                    "unexpected ML-DSA key size {bits} in embedded public key"
                ));
            }
            return Ok(alg);
        }
    }
    Err("unsupported key type in embedded public key".into())
}

// Largest valid body: a DER KmsKeyReference with a 2048-byte ARN (the
// KeyMetadata.Arn maximum) and an ML-DSA-87 SPKI (2614 bytes), about 4.7 KB.
// 8 KB, the next power of two, leaves room.
const MAX_PEM_BODY: usize = 8192;

// DER DECODER (stage 2): DER KmsKeyReference -> KmsKey
/// `vctx` must be this provider's provctx (from kms_decoder_newctx). `cin`
/// must be the core BIO OpenSSL passes for this call. `data_cb` and
/// `data_cbarg` must be the pair OpenSSL passes for this call; `data_cb` must
/// use the params only during the call: not change their data, and not keep
/// it or the `*const KmsKey` the "reference" param holds after it returns.
/// OpenSSL runs keymgmt load inside `data_cb`, so load takes its own count
/// before the decoder drops its own.
unsafe extern "C" fn kms_der_decoder_decode(
    vctx: *mut c_void,
    cin: *mut OSSL_CORE_BIO,
    _selection: c_int,
    data_cb: Option<OSSL_CALLBACK>,
    data_cbarg: *mut c_void,
    _pw_cb: Option<OSSL_PASSPHRASE_CALLBACK>,
    _pw_cbarg: *mut c_void,
) -> c_int {
    let Some(provctx) = (unsafe { KmsProvCtx::arc_from_raw(vctx) }) else {
        error!("DER decoder: null provctx");
        raise_error(PROV_R_INVALID_STATE, "DER decoder: null provctx");
        return 0;
    };
    let Some(data_cb) = data_cb else {
        error!("DER decoder: null data callback");
        raise_error(PROV_R_INVALID_STATE, "DER decoder: null data callback");
        return 0;
    };

    debug!("DER decoder (stage 2) called");

    let bin = unsafe { ffi::BIO_new_from_core_bio(provctx.libctx(), cin) };
    if bin.is_null() {
        error!("DER decoder: BIO_new_from_core_bio failed");
        raise_error(
            ffi::ERR_R_INTERNAL_ERROR,
            "DER decoder: failed to create BIO",
        );
        return 0;
    }
    let bin = unsafe { Bio::from_raw(bin) };

    // Read the DER KmsKeyReference body with a hard size cap.
    let mut body: Vec<u8> = Vec::new();
    let mut chunk = [0u8; MAX_PEM_BODY];
    loop {
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            ffi::BIO_read_ex(
                bin.as_ptr(),
                chunk.as_mut_ptr() as *mut c_void,
                chunk.len(),
                &mut bytes_read,
            )
        };
        if ok == 0 || bytes_read == 0 {
            break;
        }
        if body.len() + bytes_read > MAX_PEM_BODY {
            debug!("DER decoder: declined (input over {MAX_PEM_BODY} bytes)");
            return 1; // not ours: let another decoder try
        }
        body.extend_from_slice(&chunk[..bytes_read]);
    }
    drop(bin);

    if body.is_empty() {
        debug!("DER decoder: declined (empty input)");
        return 1; // not ours: let another decoder try
    }

    // Parse the body as the DER KmsKeyReference structure.
    // Input that is not a KmsKeyReference may be another key format:
    // decline with 1 so the next decoder tries. 0 would stop the whole decoding process.
    let Some((version, arn, spki_der)) = decode_kms_key_reference(&body) else {
        debug!("DER decoder: declined (not a DER KmsKeyReference)");
        return 1; // not ours: let another decoder try
    };
    if !SUPPORTED_KMS_KEY_REF_VERSIONS.contains(&version) {
        error!("DER decoder: unsupported KMS KEY version {version}");
        raise_error(
            PROV_R_BAD_ENCODING,
            &format!("unsupported KMS KEY version {version}"),
        );
        return 0;
    }

    if !validate_kms_arn_format(&arn) {
        error!("DER decoder: invalid KMS ARN: {}", arn.escape_debug());
        raise_error(
            PROV_R_INVALID_KEY,
            &format!("invalid KMS ARN in KMS KEY PEM: {}", arn.escape_debug()),
        );
        return 0;
    }

    debug!("DER decoder: ARN = {}", arn.escape_debug());

    // Determine key type from the embedded SPKI. (decode_kms_key_reference
    // guarantees spki_der is a non-empty SPKI SEQUENCE TLV, so no empty check.)
    let alg = match detect_key_type_from_der(&spki_der, &provctx) {
        Ok(alg) => alg,
        Err(msg) => {
            error!("DER decoder: {msg}");
            raise_error(PROV_R_INVALID_KEY, &msg);
            return 0;
        }
    };
    let type_name = key_type_to_ossl_name(alg);

    debug!("DER decoder: key type = {type_name:?}");

    let key = Arc::new(KmsKey::new(arn, alg, provctx, spki_der));
    let mut key_ptr: *const KmsKey = Arc::into_raw(key);

    // type = OSSL_OBJECT_PKEY routes this object to a provider-keymgmt
    let mut object_type: c_int = ffi::OSSL_OBJECT_PKEY;
    let params = [
        ffi::param_construct_int(c"type".as_ptr(), &mut object_type),
        ffi::param_construct_utf8_string(
            c"data-type".as_ptr(),
            type_name.as_ptr() as *mut c_char,
            type_name.to_bytes().len(),
        ),
        ffi::param_construct_octet_string(
            c"reference".as_ptr(),
            &mut key_ptr as *mut *const KmsKey as *mut c_void,
            std::mem::size_of::<*const KmsKey>(),
        ),
        OSSL_PARAM::END,
    ];

    let cb_ret = unsafe { data_cb(params.as_ptr(), data_cbarg) };

    // SAFETY: key_ptr came from Arc::into_raw above, and data_cb did not
    // change it or keep it (doc comment); this releases the count made there.
    unsafe { drop(Arc::from_raw(key_ptr)) };

    debug!("DER decoder: callback returned {cb_ret}");
    cb_ret
}

static KMS_DER_DECODER_FUNCTIONS: [OSSL_DISPATCH; 5] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_NEWCTX,
        kms_decoder_newctx as ffi::DecoderNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_FREECTX,
        kms_decoder_freectx as ffi::DecoderFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_DOES_SELECTION,
        kms_der_decoder_does_selection as ffi::DecoderDoesSelectionFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_DECODER_DECODE,
        kms_der_decoder_decode as ffi::DecoderDecodeFn
    ),
    OSSL_DISPATCH::END,
];

pub static KMS_DECODERS: [OSSL_ALGORITHM; 8] = [
    // Stage 1: PEM -> DER (strips "KMS KEY" PEM armor)
    OSSL_ALGORITHM {
        // Per provider-decoder(7): a decoder that produces DER from PEM input
        // should be named "DER".
        algorithm_names: c"DER".as_ptr(),
        property_definition: c"provider=kmssigner,input=pem".as_ptr(),
        implementation: KMS_PEM_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY PEM to DER decoder".as_ptr(),
    },
    // Stage 2: DER body -> key object (parses ARN)
    OSSL_ALGORITHM {
        algorithm_names: c"RSA:rsaEncryption".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (RSA)".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"EC:id-ecPublicKey".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (EC)".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ED25519".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (ED25519)".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-44:MLDSA44:id-ml-dsa-44:2.16.840.1.101.3.4.3.17".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (ML-DSA-44)".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-65:MLDSA65:id-ml-dsa-65:2.16.840.1.101.3.4.3.18".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (ML-DSA-65)".as_ptr(),
    },
    OSSL_ALGORITHM {
        algorithm_names: c"ML-DSA-87:MLDSA87:id-ml-dsa-87:2.16.840.1.101.3.4.3.19".as_ptr(),
        property_definition: c"provider=kmssigner,input=der,structure=KMSKEY".as_ptr(),
        implementation: KMS_DER_DECODER_FUNCTIONS.as_ptr(),
        algorithm_description: c"KMS KEY DER decoder (ML-DSA-87)".as_ptr(),
    },
    OSSL_ALGORITHM::END,
];
