//! ECDSA signature.

use std::ffi::{CString, c_int};

use crate::common::{
    EcCurve, KeyAlg, KmsDigest, KmsKeyType, kms_digest_match, kms_is_supported_digest, raise,
    raise_error, unsupported_digest_msg,
};
use crate::ctx::KmsKey;
use crate::ffi::{
    self, OSSL_DISPATCH, OSSL_PARAM, OSSL_PARAM_OCTET_STRING, OSSL_PARAM_UTF8_STRING,
    PROV_R_DIGEST_NOT_ALLOWED, PROV_R_FAILED_TO_GET_PARAMETER, PROV_R_INVALID_DIGEST,
    PROV_R_INVALID_KEY,
};
use crate::params::{Params, ParamsMut};
use crate::sig::{
    AlgState, KmsSigCtx, SigAlg, null_ctx, set_digest, set_digest_param, sig_digest_sign_final,
    sig_digest_sign_init, sig_digest_sign_update, sig_freectx, sig_get_ctx_params,
    sig_gettable_ctx_params, sig_newctx, sig_set_ctx_params, sig_settable_ctx_params,
    sig_sign_init, sign_precomputed_digest,
};
use tracing::{debug, error};

// AlgorithmIdentifiers (ecdsa-with-SHA*)
static SHA256_EC_AID: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
static SHA384_EC_AID: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
];
static SHA512_EC_AID: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04,
];

/// The ecdsa-with-SHA* AlgorithmIdentifier for `digest`.
fn ec_aid(digest: KmsDigest) -> &'static [u8] {
    match digest {
        KmsDigest::Sha256 => &SHA256_EC_AID,
        KmsDigest::Sha384 => &SHA384_EC_AID,
        KmsDigest::Sha512 => &SHA512_EC_AID,
    }
}

/// Curve of an EC key; `None` for other key types.
fn key_curve(key: &KmsKey) -> Option<EcCurve> {
    match key.alg {
        KeyAlg::Ec(curve) => Some(curve),
        _ => None,
    }
}

fn validate_curve_digest_compatibility(curve: EcCurve, digest_name: &str) -> bool {
    let want = curve.digest();
    if kms_digest_match(digest_name, want) {
        return true;
    }
    error!(
        "{} requires {}, got {digest_name}",
        curve.nist_name(),
        want.cname().to_string_lossy()
    );
    raise_error(
        PROV_R_DIGEST_NOT_ALLOWED,
        &format!(
            "{} requires {}",
            curve.nist_name(),
            want.cname().to_string_lossy()
        ),
    );
    false
}

/// ECDSA for the shared signature callbacks in `crate::sig`.
pub(crate) struct Ec;

impl SigAlg for Ec {
    const NAME: &'static str = "EC";
    const KEY_TYPE: KmsKeyType = KmsKeyType::Ec;
    const GETTABLE: &'static [OSSL_PARAM] = &EC_SIG_GETTABLE_CTX_PARAMS;
    const SETTABLE: &'static [OSSL_PARAM] = &EC_SIG_SETTABLE_CTX_PARAMS;

    fn new_state() -> AlgState {
        AlgState::Ec { digest: None }
    }
    fn set_params(ctx: Option<&mut KmsSigCtx>, params: Option<Params<'_>>) -> c_int {
        let Some(ctx) = ctx else {
            return null_ctx(Self::NAME, "set_ctx_params");
        };
        ec_set_ctx_params_inner(ctx, params)
    }
    fn get_params(ctx: Option<&KmsSigCtx>, params: ParamsMut<'_>) -> c_int {
        ec_get_ctx_params(ctx, params)
    }
    fn after_bind(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
        ec_sign_init_inner(ctx, params)
    }
    fn digest_init(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
        ec_digest_init(ctx, mdname)
    }
}

/// Sign-init after the key is bound: apply params.
fn ec_sign_init_inner(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
    if ctx.key().is_none() {
        error!("ec sign init: no key bound after bind");
        raise_error(PROV_R_INVALID_KEY, "ec sign init: no key bound after bind");
        return 0;
    }
    ec_set_ctx_params_inner(ctx, params)
}

fn ec_digest_init(ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
    if mdname.is_empty() {
        error!("ec digest init: empty digest name");
        raise_error(PROV_R_INVALID_DIGEST, "ec digest init: empty digest name");
        return 0;
    }
    let Some(key) = ctx.key() else {
        error!("ec digest init: no key bound");
        raise_error(PROV_R_INVALID_KEY, "ec digest init: no key bound");
        return 0;
    };
    // Not an EC key (sig_bind_key already checks this).
    let Some(curve) = key_curve(key) else {
        error!("ec digest init: not an EC key");
        raise_error(PROV_R_INVALID_KEY, "ec digest init: not an EC key");
        return 0;
    };
    if !validate_curve_digest_compatibility(curve, mdname) {
        return 0;
    }

    set_digest(ctx, mdname)
}

/// get_ctx_params: algorithm-id, digest-size and digest. Without a digest set,
/// the curve's digest is reported, so a bound EC key is needed.
fn ec_get_ctx_params(ctx: Option<&KmsSigCtx>, mut params: ParamsMut<'_>) -> c_int {
    // Resolve the curve (needed for the fallback when md is not yet set).
    let curve: Option<EcCurve> = ctx.and_then(|c| c.key()).and_then(key_curve);

    let md = ctx.and_then(KmsSigCtx::digest).map(|d| &d.md);

    if let Some(mut p) = params.find(c"algorithm-id") {
        // With a configured md, map its identity; otherwise the curve's default digest.
        let aid: &'static [u8] = if let Some(md) = md {
            let Some(digest) = KmsDigest::ALL.into_iter().find(|d| md.is_a(d.cname())) else {
                raise(PROV_R_INVALID_DIGEST);
                return 0;
            };
            ec_aid(digest)
        } else if let Some(curve) = curve {
            ec_aid(curve.digest())
        } else {
            error!("ec get_ctx_params: algorithm-id needs a bound EC key");
            raise_error(
                PROV_R_INVALID_KEY,
                "ec get_ctx_params: algorithm-id needs a bound EC key",
            );
            return 0;
        };
        if !p.set_octet(aid) {
            return 0;
        }
    }

    if let Some(mut p) = params.find(c"digest-size") {
        let digest_size: usize = if let Some(md) = md {
            let md_size = md.size();
            if md_size <= 0 {
                error!("ec get_ctx_params: EVP_MD_get_size returned {md_size}");
                raise(PROV_R_INVALID_DIGEST);
                return 0;
            }
            md_size as usize
        } else if let Some(curve) = curve {
            curve.digest().size()
        } else {
            error!("ec get_ctx_params: digest-size needs a bound EC key");
            raise_error(
                PROV_R_INVALID_KEY,
                "ec get_ctx_params: digest-size needs a bound EC key",
            );
            return 0;
        };
        if !p.set_size_t(digest_size) {
            return 0;
        }
    }

    if let Some(mut p) = params.find(c"digest") {
        if let Some(md) = md {
            let name = CString::new(md.name()).unwrap_or_default();
            if !p.set_utf8(&name) {
                return 0;
            }
        } else if let Some(curve) = curve {
            if !p.set_utf8(curve.digest().cname()) {
                return 0;
            }
        } else {
            error!("ec get_ctx_params: digest needs a bound EC key");
            raise_error(
                PROV_R_INVALID_KEY,
                "ec get_ctx_params: digest needs a bound EC key",
            );
            return 0;
        }
    }

    1
}

/// Shared by SET_CTX_PARAMS and sign-init.
fn ec_set_ctx_params_inner(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
    let Some(p) = params.and_then(|params| params.find(c"digest")) else {
        return 1; // no digest param - nothing to set
    };

    let mut buf = [0u8; 64];
    let Some(digest_name) = p.get_utf8(&mut buf) else {
        error!("ec set_ctx_params: failed to read 'digest' as a UTF-8 string");
        raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read digest");
        return 0;
    };

    if !kms_is_supported_digest(digest_name) {
        error!("ec set_ctx_params: unsupported digest {digest_name}");
        raise_error(PROV_R_INVALID_DIGEST, &unsupported_digest_msg());
        return 0;
    }

    // If the key is known and on a supported curve, reject an incompatible
    // curve+digest pairing.
    if let Some(curve) = ctx.key().and_then(key_curve)
        && !validate_curve_digest_compatibility(curve, digest_name)
    {
        return 0;
    }
    if set_digest_param(ctx, digest_name) == 0 {
        return 0;
    }
    debug!("ec param: digest={digest_name}");

    1
}

static EC_SIG_GETTABLE_CTX_PARAMS: [OSSL_PARAM; 4] = [
    OSSL_PARAM::template(c"algorithm-id".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::template(
        c"digest-size".as_ptr(),
        ffi::OSSL_PARAM_UNSIGNED_INTEGER,
        std::mem::size_of::<usize>(),
    ),
    OSSL_PARAM::template(c"digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

static EC_SIG_SETTABLE_CTX_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"digest".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

pub static EC_SIG_DISPATCH: [OSSL_DISPATCH; 12] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_NEWCTX,
        sig_newctx::<Ec> as ffi::SigNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_FREECTX,
        sig_freectx as ffi::SigFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SIGN_INIT,
        sig_sign_init::<Ec> as ffi::SigSignInitFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SIGN,
        sign_precomputed_digest as ffi::SigSignFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        sig_digest_sign_init::<Ec> as ffi::SigDigestSignInitFn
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
        sig_get_ctx_params::<Ec> as ffi::SigGetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        sig_gettable_ctx_params::<Ec> as ffi::SigGettableCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        sig_set_ctx_params::<Ec> as ffi::SigSetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        sig_settable_ctx_params::<Ec> as ffi::SigGettableCtxParamsFn
    ),
    OSSL_DISPATCH::END,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::aid_der::algid_oid;

    #[test]
    fn ec_curve_names_round_trip() {
        // from_name must accept exactly the supported curves (both spellings).
        for curve in EcCurve::ALL {
            assert_eq!(EcCurve::from_name(curve.sec_name()), Some(curve));
            assert_eq!(EcCurve::from_name(curve.nist_name()), Some(curve));
        }
        assert_eq!(EcCurve::from_name("brainpoolP256r1"), None);
        assert_eq!(EcCurve::from_name(""), None);
    }

    // ecdsa-with-SHA{256,384,512} = 1.2.840.10045.4.3.{2,3,4}, no parameters.
    #[test]
    fn ecdsa_aids_decode_to_expected_oids() {
        assert_eq!(algid_oid(&SHA256_EC_AID), "1.2.840.10045.4.3.2");
        assert_eq!(algid_oid(&SHA384_EC_AID), "1.2.840.10045.4.3.3");
        assert_eq!(algid_oid(&SHA512_EC_AID), "1.2.840.10045.4.3.4");
    }

    #[test]
    fn curve_lookup_by_sec_and_nist_names() {
        for name in ["prime256v1", "P-256"] {
            assert_eq!(EcCurve::from_name(name).unwrap().nist_name(), "P-256");
        }
        for name in ["secp384r1", "P-384"] {
            assert_eq!(EcCurve::from_name(name).unwrap().nist_name(), "P-384");
        }
        for name in ["secp521r1", "P-521"] {
            assert_eq!(EcCurve::from_name(name).unwrap().nist_name(), "P-521");
        }
        assert_eq!(
            EcCurve::from_name("secp256k1").unwrap().nist_name(),
            "secp256k1"
        );
        assert!(EcCurve::from_name("brainpoolP256r1").is_none());
        assert!(EcCurve::from_name("").is_none());
    }

    #[test]
    fn curve_digest_pairing_policy() {
        let p256 = EcCurve::P256;
        // KMS pairs exactly one digest per curve; aliases accepted
        assert!(validate_curve_digest_compatibility(p256, "SHA256"));
        assert!(validate_curve_digest_compatibility(p256, "SHA2-256"));
        assert!(!validate_curve_digest_compatibility(p256, "SHA384"));
        assert!(!validate_curve_digest_compatibility(p256, "SHA512"));

        let k1 = EcCurve::Secp256k1;
        assert!(validate_curve_digest_compatibility(k1, "SHA256"));
        assert!(!validate_curve_digest_compatibility(k1, "SHA512"));

        let p521 = EcCurve::P521;
        assert!(validate_curve_digest_compatibility(p521, "SHA512"));
        assert!(!validate_curve_digest_compatibility(p521, "SHA256"));
    }
}
