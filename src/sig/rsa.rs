//! RSA signature (PKCS#1 v1.5 and PSS).

use std::ffi::{CString, c_int};
// The unit tests below build C strings for OSSL_PARAM entries.
#[cfg(test)]
use std::ffi::c_char;

use crate::common::{KmsKeyType, kms_is_supported_digest, raise_error, unsupported_digest_msg};
use crate::ffi::{
    self, OSSL_DISPATCH, OSSL_PARAM, OSSL_PARAM_INTEGER, OSSL_PARAM_OCTET_STRING,
    OSSL_PARAM_UTF8_STRING, PROV_R_FAILED_TO_GET_PARAMETER,
    PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE, PROV_R_INVALID_DIGEST, PROV_R_INVALID_KEY,
    PROV_R_INVALID_MGF1_MD, PROV_R_INVALID_SALT_LENGTH, PROV_R_INVALID_STATE, RSA_PKCS1_PADDING,
    RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_AUTO, RSA_PSS_SALTLEN_AUTO_DIGEST_MAX,
    RSA_PSS_SALTLEN_DIGEST, RSA_PSS_SALTLEN_MAX,
};
use crate::params::{Params, ParamsMut};
use crate::sig::{
    AlgState, KmsSigCtx, OwnedMd, RsaState, SigAlg, null_ctx, set_digest, set_digest_param,
    sig_digest_sign_final, sig_digest_sign_init, sig_digest_sign_update, sig_freectx,
    sig_get_ctx_params, sig_gettable_ctx_params, sig_newctx, sig_set_ctx_params,
    sig_settable_ctx_params, sig_sign_init, sign_precomputed_digest,
};
use tracing::{debug, error};

fn resolve_rsa_padding_mode(pad_mode_str: &str) -> Option<c_int> {
    match pad_mode_str {
        "pss" => Some(RSA_PKCS1_PSS_PADDING),
        "pkcs1" => Some(RSA_PKCS1_PADDING),
        _ => None,
    }
}

fn set_rsa_padding_mode(ctx: &mut KmsSigCtx, pad_mode_str: &str) -> bool {
    match resolve_rsa_padding_mode(pad_mode_str) {
        Some(mode) => set_rsa_pss(ctx, mode == RSA_PKCS1_PSS_PADDING),
        None => {
            error!("unsupported RSA padding mode: {pad_mode_str}");
            raise_error(
                PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                "supported: pss, pkcs1",
            );
            false
        }
    }
}

/// The RSA state of `ctx`; raises and returns None if `ctx` is not RSA.
fn rsa_state(ctx: &mut KmsSigCtx) -> Option<&mut RsaState> {
    let rsa = ctx.rsa_mut();
    if rsa.is_none() {
        error!("rsa set_ctx_params: not an RSA signature context");
        raise_error(
            PROV_R_INVALID_STATE,
            "rsa set_ctx_params: not an RSA signature context",
        );
    }
    rsa
}

fn set_rsa_pss(ctx: &mut KmsSigCtx, pss: bool) -> bool {
    let Some(rsa) = rsa_state(ctx) else {
        return false;
    };
    rsa.pss = pss;
    true
}

/// RSA (PKCS#1 v1.5 and PSS) for the shared signature callbacks in `crate::sig`.
pub(crate) struct Rsa;

impl SigAlg for Rsa {
    const NAME: &'static str = "RSA";
    const KEY_TYPE: KmsKeyType = KmsKeyType::Rsa;
    const GETTABLE: &'static [OSSL_PARAM] = &RSA_SIG_GETTABLE_CTX_PARAMS;
    const SETTABLE: &'static [OSSL_PARAM] = &RSA_SIG_SETTABLE_CTX_PARAMS;

    fn new_state() -> AlgState {
        AlgState::Rsa(RsaState::default())
    }
    fn set_params(ctx: Option<&mut KmsSigCtx>, params: Option<Params<'_>>) -> c_int {
        let Some(ctx) = ctx else {
            return null_ctx(Self::NAME, "set_ctx_params");
        };
        rsa_set_ctx_params_inner(ctx, params)
    }
    fn get_params(ctx: Option<&KmsSigCtx>, params: ParamsMut<'_>) -> c_int {
        let Some(ctx) = ctx else {
            return 0;
        };
        rsa_get_ctx_params(ctx, params)
    }
    fn after_bind(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
        rsa_sign_init_inner(ctx, params)
    }
    fn digest_init(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
        rsa_digest_init(ctx, mdname)
    }
}

fn parse_pss_saltlen(s: &str) -> Option<c_int> {
    match s {
        "digest" => Some(RSA_PSS_SALTLEN_DIGEST),
        "auto" => Some(RSA_PSS_SALTLEN_AUTO),
        "max" => Some(RSA_PSS_SALTLEN_MAX),
        "auto-digestmax" => Some(RSA_PSS_SALTLEN_AUTO_DIGEST_MAX),
        _ => s.parse().ok(),
    }
}

/// Shared by SET_CTX_PARAMS and sign-init.
fn rsa_set_ctx_params_inner(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
    let Some(params) = params else {
        return 1;
    };

    // Padding mode (both string and integer forms)
    if let Some(p) = params.find(c"pad-mode") {
        if p.data_type() == OSSL_PARAM_UTF8_STRING {
            let mut buf = [0u8; 64];
            let Some(s) = p.get_utf8(&mut buf) else {
                error!("rsa set_ctx_params: failed to read 'pad-mode' as a UTF-8 string");
                raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read pad-mode");
                return 0;
            };
            if !set_rsa_padding_mode(ctx, s) {
                return 0;
            }
        } else if p.data_type() == OSSL_PARAM_INTEGER {
            let Some(pad_mode_int) = p.get_int() else {
                raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read pad-mode");
                return 0;
            };
            if pad_mode_int != RSA_PKCS1_PSS_PADDING && pad_mode_int != RSA_PKCS1_PADDING {
                error!("unsupported RSA padding mode (numeric): {pad_mode_int}");
                raise_error(
                    PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                    "supported: pss (6), pkcs1 (1)",
                );
                return 0;
            }
            if !set_rsa_pss(ctx, pad_mode_int == RSA_PKCS1_PSS_PADDING) {
                return 0;
            }
        } else {
            error!("rsa set_ctx_params: 'pad-mode' is neither a string nor an integer");
            raise_error(
                PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                "pad-mode must be a string or an integer",
            );
            return 0;
        }
        debug!(
            "rsa param: padding={}",
            if ctx.uses_pss() { "pss" } else { "pkcs1" }
        );
    }

    // PSS salt length. KMS always uses salt = digest length.
    if let Some(p) = params.find(c"saltlen") {
        let saltlen = if p.data_type() == OSSL_PARAM_UTF8_STRING {
            let mut buf = [0u8; 64];
            let Some(sval) = p.get_utf8(&mut buf) else {
                error!("RSA PSS saltlen: failed to read as a UTF-8 string");
                raise_error(PROV_R_INVALID_SALT_LENGTH, "invalid RSA PSS salt length");
                return 0;
            };
            let Some(v) = parse_pss_saltlen(sval) else {
                error!("invalid RSA PSS saltlen string: {sval}");
                raise_error(PROV_R_INVALID_SALT_LENGTH, "invalid RSA PSS salt length");
                return 0;
            };
            v
        } else if let Some(v) = p.get_int() {
            v
        } else {
            error!("RSA PSS saltlen: neither an integer nor a UTF-8 string");
            raise_error(PROV_R_INVALID_SALT_LENGTH, "invalid RSA PSS salt length");
            return 0;
        };
        if saltlen > 0
            || saltlen == RSA_PSS_SALTLEN_DIGEST
            || saltlen == RSA_PSS_SALTLEN_AUTO_DIGEST_MAX
        {
            let Some(rsa) = rsa_state(ctx) else {
                return 0;
            };
            rsa.pss_saltlen = Some(saltlen);
            debug!("rsa param: saltlen={saltlen}");
        } else {
            error!("unsupported RSA PSS saltlen value: {saltlen}");
            raise_error(
                PROV_R_INVALID_SALT_LENGTH,
                "KMS only supports salt length = digest length",
            );
            return 0;
        }
    }

    // MGF1 digest.
    if let Some(p) = params.find(c"mgf1-digest") {
        let mut buf = [0u8; 64];
        let Some(mgf1_md) = p.get_utf8(&mut buf) else {
            error!("rsa set_ctx_params: failed to read 'mgf1-digest' as a UTF-8 string");
            raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read mgf1-digest");
            return 0;
        };
        if !kms_is_supported_digest(mgf1_md) {
            error!("unsupported RSA PSS MGF1 digest: {mgf1_md}");
            raise_error(PROV_R_INVALID_MGF1_MD, &unsupported_digest_msg());
            return 0;
        }
        let Some(rsa) = rsa_state(ctx) else {
            return 0;
        };
        rsa.mgf1_mdname = Some(mgf1_md.to_string());
        debug!("rsa param: mgf1-digest={mgf1_md}");
    }

    // Signing digest: record it; on the DigestSign path also rebuild the
    // digest context for it (nothing has been hashed yet).
    if let Some(p) = params.find(c"digest") {
        let mut buf = [0u8; 64];
        let Some(digest_name) = p.get_utf8(&mut buf) else {
            error!("rsa set_ctx_params: failed to read 'digest' as a UTF-8 string");
            raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read digest");
            return 0;
        };
        if !kms_is_supported_digest(digest_name) {
            error!("unsupported RSA digest: {digest_name}");
            raise_error(PROV_R_INVALID_DIGEST, &unsupported_digest_msg());
            return 0;
        }
        if set_digest_param(ctx, digest_name) == 0 {
            return 0;
        }
        debug!("rsa param: digest={digest_name}");
    }

    1
}

/// Apply the sign-init params once the key is bound.
fn rsa_sign_init_inner(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
    // newctx starts with PKCS#1 v1.5; set_ctx_params may set PSS.
    if rsa_set_ctx_params_inner(ctx, params) == 0 {
        return 0;
    }
    if ctx.key().is_none() {
        error!("rsa sign init: no key bound after bind");
        raise_error(PROV_R_INVALID_KEY, "rsa sign init: no key bound after bind");
        return 0;
    }
    1
}

/// Validate the digest for RSA and set up the running hash.
fn rsa_digest_init(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
    if mdname.is_empty() {
        error!("rsa digest init: empty digest name");
        raise_error(PROV_R_INVALID_DIGEST, "rsa digest init: empty digest name");
        return 0;
    }
    if !kms_is_supported_digest(mdname) {
        error!("unsupported RSA digest: {mdname}");
        raise_error(PROV_R_INVALID_DIGEST, &unsupported_digest_msg());
        return 0;
    }

    if set_digest(ctx, mdname) == 0 {
        return 0;
    }

    1
}

// RSA AlgorithmIdentifier DER tables
// PKCS#1 v1.5 algorithm IDs (sha{256,384,512}WithRSAEncryption)
static SHA256_RSA_AID: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
static SHA384_RSA_AID: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
];
static SHA512_RSA_AID: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
];

// RSASSA-PSS algorithm IDs (hash, MGF1=hash, saltlen=digest length)
static SHA256_PSS_AID: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0,
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03,
    0x02, 0x01, 0x20,
];
static SHA384_PSS_AID: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0,
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa2, 0x03,
    0x02, 0x01, 0x30,
];
static SHA512_PSS_AID: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0,
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
    0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa2, 0x03,
    0x02, 0x01, 0x40,
];

/// Select the AlgorithmIdentifier for the configured digest + padding.
fn get_rsa_algorithm_id(md: &OwnedMd, use_pss: bool) -> Option<&'static [u8]> {
    let table: [(&std::ffi::CStr, &'static [u8], &'static [u8]); 3] = [
        (c"SHA256", &SHA256_RSA_AID, &SHA256_PSS_AID),
        (c"SHA384", &SHA384_RSA_AID, &SHA384_PSS_AID),
        (c"SHA512", &SHA512_RSA_AID, &SHA512_PSS_AID),
    ];
    for (name, pkcs1_aid, pss_aid) in table {
        if md.is_a(name) {
            return Some(if use_pss { pss_aid } else { pkcs1_aid });
        }
    }
    error!("no AlgorithmIdentifier for configured RSA digest");
    raise_error(
        PROV_R_INVALID_DIGEST,
        "no AlgorithmIdentifier for configured digest",
    );
    None
}

fn rsa_get_ctx_params(ctx: &KmsSigCtx, mut params: ParamsMut<'_>) -> c_int {
    let md = ctx.digest().map(|d| &d.md);
    let md_name = || CString::new(md.map_or("", |m| m.name())).unwrap_or_default();
    let no_md = || {
        error!("rsa get_ctx_params: no digest set");
        raise_error(PROV_R_INVALID_DIGEST, "rsa get_ctx_params: no digest set");
        0
    };

    if let Some(mut p) = params.find(c"algorithm-id") {
        let Some(md) = md else {
            return no_md();
        };
        let Some(aid) = get_rsa_algorithm_id(md, ctx.uses_pss()) else {
            return 0;
        };
        if !p.set_octet(aid) {
            return 0;
        }
    }

    if let Some(mut p) = params.find(c"digest") {
        if md.is_none() {
            return no_md();
        }
        if !p.set_utf8(&md_name()) {
            return 0;
        }
    }

    if let Some(mut p) = params.find(c"pad-mode") {
        let ok = if p.data_type() == OSSL_PARAM_INTEGER {
            p.set_int(if ctx.uses_pss() {
                RSA_PKCS1_PSS_PADDING
            } else {
                RSA_PKCS1_PADDING
            })
        } else if ctx.uses_pss() {
            p.set_utf8(c"pss")
        } else {
            p.set_utf8(c"pkcs1")
        };
        if !ok {
            return 0;
        }
    }

    // KMS always uses salt length = digest length
    if let Some(mut p) = params.find(c"saltlen") {
        let ok = if p.data_type() == OSSL_PARAM_INTEGER {
            p.set_int(RSA_PSS_SALTLEN_DIGEST)
        } else {
            p.set_utf8(c"digest")
        };
        if !ok {
            return 0;
        }
    }

    // KMS always uses the same digest for MGF1
    if let Some(mut p) = params.find(c"mgf1-digest") {
        if md.is_none() {
            return no_md();
        }
        if !p.set_utf8(&md_name()) {
            return 0;
        }
    }

    1
}

static RSA_SIG_GETTABLE_CTX_PARAMS: [OSSL_PARAM; 8] = [
    OSSL_PARAM::template(c"algorithm-id".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::template(c"digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(c"pad-mode".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(
        c"pad-mode".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(c"saltlen".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(
        c"saltlen".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(c"mgf1-digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

static RSA_SIG_SETTABLE_CTX_PARAMS: [OSSL_PARAM; 7] = [
    OSSL_PARAM::template(c"pad-mode".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(
        c"pad-mode".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(c"saltlen".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(
        c"saltlen".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::template(c"mgf1-digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::template(c"digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

pub static RSA_SIG_DISPATCH: [OSSL_DISPATCH; 12] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_NEWCTX,
        sig_newctx::<Rsa> as ffi::SigNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_FREECTX,
        sig_freectx as ffi::SigFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SIGN_INIT,
        sig_sign_init::<Rsa> as ffi::SigSignInitFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SIGN,
        sign_precomputed_digest as ffi::SigSignFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        sig_digest_sign_init::<Rsa> as ffi::SigDigestSignInitFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
        sig_digest_sign_update as ffi::SigDigestSignUpdateFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
        sig_digest_sign_final as ffi::SigDigestSignFinalFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
        sig_get_ctx_params::<Rsa> as ffi::SigGetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        sig_gettable_ctx_params::<Rsa> as ffi::SigGettableCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        sig_set_ctx_params::<Rsa> as ffi::SigSetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        sig_settable_ctx_params::<Rsa> as ffi::SigGettableCtxParamsFn
    ),
    OSSL_DISPATCH::END,
];

#[cfg(test)]
mod aid_tests {
    use super::*;
    use crate::sig::aid_der::{algid_oid_with_null_params, pss_params};

    // 1.2.840.113549.1.1.{11,12,13} = sha{256,384,512}WithRSAEncryption,
    // with explicit NULL parameters (PKCS#1 v1.5).
    #[test]
    fn pkcs1_v15_aids_decode_to_expected_oids() {
        assert_eq!(
            algid_oid_with_null_params(&SHA256_RSA_AID),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(
            algid_oid_with_null_params(&SHA384_RSA_AID),
            "1.2.840.113549.1.1.12"
        );
        assert_eq!(
            algid_oid_with_null_params(&SHA512_RSA_AID),
            "1.2.840.113549.1.1.13"
        );
    }

    // id-RSASSA-PSS (1.2.840.113549.1.1.10) with hash = MGF1 hash and
    // saltLength = digest length (32/48/64).
    #[test]
    fn pss_aids_decode_to_expected_params() {
        const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
        const ID_MGF1: &str = "1.2.840.113549.1.1.8";
        const SHA256: &str = "2.16.840.1.101.3.4.2.1";
        const SHA384: &str = "2.16.840.1.101.3.4.2.2";
        const SHA512: &str = "2.16.840.1.101.3.4.2.3";

        for (aid, hash, salt) in [
            (&SHA256_PSS_AID, SHA256, 32u64),
            (&SHA384_PSS_AID, SHA384, 48u64),
            (&SHA512_PSS_AID, SHA512, 64u64),
        ] {
            let p = pss_params(aid);
            assert_eq!(p.alg_oid, RSASSA_PSS, "PSS alg OID");
            assert_eq!(p.mgf1_oid, ID_MGF1, "MGF1 OID");
            assert_eq!(p.hash_oid, hash, "hashAlgorithm");
            assert_eq!(p.mgf1_hash_oid, hash, "MGF1 hash must equal signing digest");
            assert_eq!(p.salt_len, salt, "saltLength must equal digest length");
        }
    }
}

#[cfg(test)]
mod saltlen_parse_tests {
    use super::*;

    #[test]
    fn named_sentinels_map_like_the_default_provider() {
        assert_eq!(parse_pss_saltlen("digest"), Some(-1));
        assert_eq!(parse_pss_saltlen("auto"), Some(-2));
        assert_eq!(parse_pss_saltlen("max"), Some(-3));
        assert_eq!(parse_pss_saltlen("auto-digestmax"), Some(-4));
    }

    #[test]
    fn decimal_integers_parse() {
        assert_eq!(parse_pss_saltlen("32"), Some(32));
        assert_eq!(parse_pss_saltlen("0"), Some(0));
        assert_eq!(parse_pss_saltlen("-1"), Some(-1));
        assert_eq!(parse_pss_saltlen("-4"), Some(-4));
    }

    // Stricter than atoi: junk is rejected, not silently read as 0 or a prefix.
    #[test]
    fn non_integers_are_rejected() {
        for bad in ["", "32abc", " 32", "3.2", "digests", "0x20"] {
            assert_eq!(parse_pss_saltlen(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod sig_ctx_tests {
    //! Offline signing-context tests: a `KmsSigCtx` bound to a fake RSA key.
    //! No KMS call is made.
    use super::*;
    use crate::common::{KeyAlg, RsaBits};
    use crate::ctx::{KmsKey, KmsProvCtx};
    use crate::kms::KmsClient;
    use crate::sig::check_pss_params;
    use std::sync::Arc;

    /// Run `f` on a fresh RSA-2048 signing context in PSS mode.
    fn with_pss_ctx(f: impl FnOnce(&mut KmsSigCtx)) {
        // libctx = null -> default library context.
        let prov = Arc::new(unsafe { KmsProvCtx::new(KmsClient::new(), std::ptr::null_mut()) });
        let key = Arc::new(KmsKey::new(
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
                .to_string(),
            KeyAlg::Rsa(RsaBits::Rsa2048),
            Arc::clone(&prov),
            Vec::new(),
        ));
        let mut ctx = KmsSigCtx {
            propq: None,
            kms_key: Some(key),
            provctx: prov,
            alg: AlgState::Rsa(RsaState {
                pss: true,
                ..RsaState::default()
            }),
        };
        f(&mut ctx);
    }

    /// set_ctx_params with an INTEGER `saltlen`
    fn set_saltlen_int(ctx: &mut KmsSigCtx, mut v: c_int) -> c_int {
        let params = [
            ffi::param_construct_int(c"saltlen".as_ptr(), &mut v),
            OSSL_PARAM::END,
        ];
        rsa_set_ctx_params_inner(ctx, unsafe { Params::from_raw(params.as_ptr()) })
    }

    fn set_mgf1(ctx: &mut KmsSigCtx, md: &std::ffi::CStr) -> c_int {
        let params = [
            ffi::param_construct_utf8_string(
                c"mgf1-digest".as_ptr(),
                md.as_ptr() as *mut c_char,
                md.to_bytes().len(),
            ),
            OSSL_PARAM::END,
        ];
        rsa_set_ctx_params_inner(ctx, unsafe { Params::from_raw(params.as_ptr()) })
    }

    /// Options are only recorded when they arrive; `check_pss_params` compares
    /// them with the final digest length at sign time.
    #[test]
    fn saltlen_is_checked_against_the_final_digest() {
        with_pss_ctx(|ctx| {
            assert_eq!(
                set_saltlen_int(ctx, 48),
                1,
                "recorded, whatever digest is set now"
            );
            assert!(check_pss_params(ctx, 48), "48 = SHA-384 length");
            assert!(!check_pss_params(ctx, 32), "48 != SHA-256 length");
            assert_eq!(set_saltlen_int(ctx, RSA_PSS_SALTLEN_DIGEST), 1);
            assert!(check_pss_params(ctx, 32), "digest (-1) replaces the number");
            assert_eq!(set_saltlen_int(ctx, RSA_PSS_SALTLEN_AUTO_DIGEST_MAX), 1);
            for bad in [0, RSA_PSS_SALTLEN_AUTO, RSA_PSS_SALTLEN_MAX, -5] {
                assert_eq!(set_saltlen_int(ctx, bad), 0, "saltlen {bad}");
            }
        });
    }

    #[test]
    fn mgf1_digest_is_checked_against_the_final_digest() {
        with_pss_ctx(|ctx| {
            assert_eq!(set_mgf1(ctx, c"SHA256"), 1);
            assert!(check_pss_params(ctx, 32), "MGF1 = signing digest");
            assert!(!check_pss_params(ctx, 48), "SHA-256 MGF1 vs SHA-384");
            assert_eq!(set_mgf1(ctx, c"SHA1"), 0, "SHA-1 MGF1 is not supported");
        });
    }

    #[test]
    fn pss_options_are_rejected_for_pkcs1() {
        with_pss_ctx(|ctx| {
            ctx.rsa_mut().unwrap().pss = false;
            assert!(check_pss_params(ctx, 32), "no PSS options: fine");
            assert_eq!(set_saltlen_int(ctx, RSA_PSS_SALTLEN_DIGEST), 1);
            assert!(!check_pss_params(ctx, 32), "saltlen:digest needs PSS");
        });
        with_pss_ctx(|ctx| {
            ctx.rsa_mut().unwrap().pss = false;
            assert_eq!(set_mgf1(ctx, c"SHA256"), 1);
            assert!(!check_pss_params(ctx, 32), "mgf1 needs PSS");
        });
    }
}

#[cfg(test)]
mod padding_mode_tests {
    use super::resolve_rsa_padding_mode;
    use crate::ffi::{RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING};

    #[test]
    fn pss_and_pkcs1_map_to_their_constants() {
        assert_eq!(resolve_rsa_padding_mode("pss"), Some(RSA_PKCS1_PSS_PADDING));
        assert_eq!(resolve_rsa_padding_mode("pkcs1"), Some(RSA_PKCS1_PADDING));
    }

    #[test]
    fn the_two_modes_are_distinct() {
        assert_ne!(RSA_PKCS1_PSS_PADDING, RSA_PKCS1_PADDING);
    }

    #[test]
    fn unsupported_or_misspelled_modes_are_rejected() {
        // Only the exact lowercase tokens are accepted; anything else is rejected.
        for s in [
            "", "PSS", "PKCS1", "Pss", "pkcs1v15", "oaep", "none", "x931", "sslv23", "pss ",
            " pkcs1", "pkcs",
        ] {
            assert_eq!(
                resolve_rsa_padding_mode(s),
                None,
                "padding mode {s:?} must be rejected"
            );
        }
    }
}
