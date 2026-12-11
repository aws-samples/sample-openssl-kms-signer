//! ML-DSA signature (ML-DSA-44/65/87).

use std::ffi::c_int;
use std::sync::Arc;

use crate::common::{KMS_RAW_MESSAGE_MAX, KeyAlg, KmsKeyType, MlDsaLevel, raise, raise_error};
use crate::ctx::KmsKey;
use crate::ffi::{
    self, ERR_R_MALLOC_FAILURE, OSSL_DISPATCH, OSSL_PARAM, OSSL_PARAM_INTEGER,
    OSSL_PARAM_OCTET_STRING, PROV_R_FAILED_TO_GET_PARAMETER, PROV_R_INVALID_DIGEST,
    PROV_R_INVALID_INPUT_LENGTH, PROV_R_INVALID_KEY,
};
use crate::params::{Params, ParamsMut};
use crate::sig::{
    AlgState, KmsSigCtx, OneShot, OwnedMd, OwnedMdCtx, SigAlg, fetch_digest, has_key, init_key,
    null_ctx, sig_digest_sign, sig_digest_sign_init, sig_freectx, sig_get_ctx_params,
    sig_gettable_ctx_params, sig_newctx, sig_set_ctx_params, sig_settable_ctx_params,
};
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use tracing::{debug, error};

/// External-mu length in bytes
const MLDSA_MU_LEN: usize = 64;

/// Expected raw encoded public-key length (bytes) for an ML-DSA security level.
fn mldsa_encoded_pub_len(level: MlDsaLevel) -> usize {
    (level.pub_key_bits() / 8) as usize
}

/// `ML-DSA-MU` is not available in 3.x.
/// <https://docs.openssl.org/4.0/man7/EVP_MD-ML-DSA-MU/>
fn mldsa_mu_available() -> bool {
    ffi::openssl_version_num() >= 0x4000_0000
}

/// Compute the ML-DSA external-mu over `message` with an empty context string,
/// using a pre-fetched `ML-DSA-MU` digest.
///
/// Returns the 64-byte mu, or `None` on failure
fn compute_mldsa_mu(md: &OwnedMd, encoded_pub: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    if md.is_null() {
        error!("ml-dsa mu: no ML-DSA-MU digest");
        raise_error(PROV_R_INVALID_DIGEST, "ml-dsa mu: no ML-DSA-MU digest");
        return None;
    }
    let mut mdctx = OwnedMdCtx::new();
    if mdctx.is_null() {
        error!("ml-dsa mu: EVP_MD_CTX allocation failed");
        raise(ERR_R_MALLOC_FAILURE);
        return None;
    }

    let mut mu = vec![0u8; MLDSA_MU_LEN];
    if let Err(step) = mdctx.xof_with_octet(md, c"pub", encoded_pub, message, &mut mu) {
        let hint = if step == "DigestInit" {
            " (is the 'pub' key valid?)"
        } else {
            ""
        };
        let msg = format!("ML-DSA-MU {step} failed{hint}");
        error!("{msg}");
        raise_error(PROV_R_INVALID_DIGEST, &msg);
        return None;
    }
    Some(mu)
}

/// ML-DSA-44/65/87 for the shared signature callbacks in `crate::sig`.
pub(crate) struct MlDsa;

impl SigAlg for MlDsa {
    const NAME: &'static str = "ML-DSA";
    const KEY_TYPE: KmsKeyType = KmsKeyType::MlDsa;
    const GETTABLE: &'static [OSSL_PARAM] = &MLDSA_SIG_GETTABLE_CTX_PARAMS;
    const SETTABLE: &'static [OSSL_PARAM] = &MLDSA_SIG_SETTABLE_CTX_PARAMS;

    fn new_state() -> AlgState {
        AlgState::MlDsa { mu: false }
    }
    /// The only param is `mu`.
    fn set_params(ctx: Option<&mut KmsSigCtx>, params: Option<Params<'_>>) -> c_int {
        let Some(ctx) = ctx else {
            return null_ctx(Self::NAME, "set_ctx_params");
        };
        if let Some(p) = params.and_then(|params| params.find(c"mu")) {
            let Some(mu) = p.get_int() else {
                error!("ml-dsa set_ctx_params: failed to read 'mu' as an integer");
                raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read mu");
                return 0;
            };
            set_mu(ctx, mu != 0);
            debug!("ml-dsa param: mu={mu}");
        }
        1
    }
    fn get_params(ctx: Option<&KmsSigCtx>, params: ParamsMut<'_>) -> c_int {
        mldsa_get_ctx_params(ctx, params)
    }
    /// Check the key, turn `mu` off, then apply `params`.
    fn after_bind(ctx: &mut KmsSigCtx, params: Option<Params<'_>>) -> c_int {
        // sig_bind_key has already checked that the key is ML-DSA.
        if ctx.key().is_none() {
            error!("ml-dsa sign init: no key bound after bind");
            raise_error(
                PROV_R_INVALID_KEY,
                "ml-dsa sign init: no key bound after bind",
            );
            return 0;
        }
        set_mu(ctx, false);
        Self::set_params(Some(ctx), params)
    }
    /// ML-DSA takes no external digest.
    fn digest_init(_ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
        if !mdname.is_empty() {
            error!("ml-dsa digest sign init: explicit digest '{mdname}' not supported");
            raise_error(
                PROV_R_INVALID_DIGEST,
                "Explicit digest not supported for ML-DSA operations",
            );
            return 0;
        }
        1
    }
    /// The digest check comes before the key check; `mu` is turned off before
    /// the params are applied.
    fn digest_sign_init(
        ctx: &mut KmsSigCtx,
        mdname: &str,
        key: Option<Arc<KmsKey>>,
        params: Option<Params<'_>>,
    ) -> c_int {
        if Self::digest_init(ctx, mdname) == 0 || !has_key::<Self>(ctx, key.as_ref()) {
            return 0;
        }
        set_mu(ctx, false);
        if key.is_some() {
            debug!("ML-DSA signature sign_init");
        }
        init_key::<Self>(ctx, key, params)
    }
}

fn set_mu(ctx: &mut KmsSigCtx, on: bool) {
    if let AlgState::MlDsa { mu } = &mut ctx.alg {
        *mu = on;
    }
}

impl OneShot for MlDsa {
    const SPEC: SigningAlgorithmSpec = SigningAlgorithmSpec::MlDsaShake256;

    type Info = MlDsaLevel;

    fn check(key: &KmsKey) -> Option<(MlDsaLevel, usize)> {
        let KeyAlg::MlDsa(level) = key.alg else {
            error!("ml-dsa digest sign: not an ML-DSA key");
            raise_error(PROV_R_INVALID_KEY, "ml-dsa digest sign: not an ML-DSA key");
            return None;
        };
        Some((level, level.sig_len()))
    }

    fn message(
        ctx: &KmsSigCtx,
        key: &KmsKey,
        &level: &MlDsaLevel,
        tbs: &[u8],
    ) -> Option<(Vec<u8>, MessageType)> {
        let tbslen = tbs.len();
        let prov = ctx.provctx();

        // Determine the KMS message bytes and MessageType:
        //
        // 1. Caller supplied mu (e.g. `-pkeyopt mu:1`): `tbs` already IS the 64-byte mu
        //    -> send it as EXTERNAL_MU.
        // 2. Raw message, `ML-DSA-MU` available (OpenSSL 4) and the public key cached:
        //    compute the 64-byte mu from the message provider-side and send as EXTERNAL_MU.
        // 3. Otherwise (OpenSSL 3, or no cached public key, e.g. an ARN key via
        //    dgst/pkeyutl): fall back to MessageType::Raw, sending the whole message to KMS.
        let mu = matches!(ctx.alg, AlgState::MlDsa { mu: true });
        if mu {
            // Case 1: caller-supplied mu - must be exactly 64 bytes.
            if tbslen != MLDSA_MU_LEN {
                error!("ml-dsa EXTERNAL_MU requires exactly {MLDSA_MU_LEN}-byte mu, got {tbslen}");
                raise_error(
                    PROV_R_INVALID_INPUT_LENGTH,
                    &format!(
                        "EXTERNAL_MU requires exactly {MLDSA_MU_LEN}-byte mu value, got {tbslen}"
                    ),
                );
                return None;
            }
            debug!("ML-DSA sign: EXTERNAL_MU (caller-supplied {MLDSA_MU_LEN}-byte mu)");
            Some((tbs.to_vec(), MessageType::ExternalMu))
        } else if mldsa_mu_available() && key.has_cached_spki_der() {
            // Case 2: OpenSSL 4 AND the public key is ALREADY available locally
            //   - a KMS KEY PEM embeds the SPKI, so it is always present; and
            //   - a cert op (req/x509) exports the public key to build the
            //     certificate BEFORE it signs, so by sign time the SPKI is cached
            //     even for an ARN-referenced key.
            // For a PEM key this is the PEM's SPKI, not checked against KMS online:
            // if it does not match the key behind the ARN, the verification fails.
            let md = fetch_digest(prov, "ML-DSA-MU", ctx.propq.as_ref());
            if md.is_null() {
                return None;
            }
            // Use the cached SPKI (no KMS API call).
            let spki = key.cached_spki_der();
            let Some(encoded_pub) = crate::asn1::spki_encoded_public_key(&spki) else {
                error!("ml-dsa sign: could not extract encoded public key from SPKI for mu");
                raise_error(
                    PROV_R_INVALID_KEY,
                    "could not extract ML-DSA encoded public key from SPKI for mu computation",
                );
                return None;
            };
            // Guard against a level/key mismatch
            let want = mldsa_encoded_pub_len(level);
            if encoded_pub.len() != want {
                error!(
                    "ml-dsa sign: encoded public key length {} != level {} expected {want}",
                    encoded_pub.len(),
                    level.digits()
                );
                raise_error(
                    PROV_R_INVALID_KEY,
                    &format!(
                        "ML-DSA encoded public key length {} does not match level {} (expected {want})",
                        encoded_pub.len(),
                        level.digits()
                    ),
                );
                return None;
            }
            let mu = compute_mldsa_mu(&md, &encoded_pub, tbs)?;
            debug!("ML-DSA sign: EXTERNAL_MU (provider-computed mu from {tbslen}-byte message)");
            Some((mu, MessageType::ExternalMu))
        } else {
            // Case 3: RAW fallback.
            if tbslen > KMS_RAW_MESSAGE_MAX {
                let remedy = if mldsa_mu_available() {
                    // (b) OpenSSL 4 but the public key is not available locally.
                    "the public key is not available locally. The provider will \
                     not call kms:GetPublicKey solely to compute mu"
                } else {
                    // (a) OpenSSL 3: no ML-DSA-MU digest at all.
                    "this OpenSSL lacks the ML-DSA-MU digest (added in 4.0.0) that lets the \
                     provider compute a 64-byte external mu from a raw message"
                };
                let msg = format!(
                    "ML-DSA message is {tbslen} bytes but the KMS RAW limit is \
                     {KMS_RAW_MESSAGE_MAX} ({}); {remedy}.",
                    ffi::openssl_version()
                );
                error!("{msg}");
                raise_error(PROV_R_INVALID_INPUT_LENGTH, &msg);
                return None;
            }
            debug!("ML-DSA sign: RAW ({tbslen}-byte message)");
            Some((tbs.to_vec(), MessageType::Raw))
        }
    }
}

// ML-DSA OIDs: 2.16.840.1.101.3.4.3.{17,18,19}
static MLDSA44_AID: [u8; 13] = [
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];
static MLDSA65_AID: [u8; 13] = [
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
static MLDSA87_AID: [u8; 13] = [
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// get_ctx_params: only algorithm-id, which needs a bound ML-DSA key.
fn mldsa_get_ctx_params(ctx: Option<&KmsSigCtx>, mut params: ParamsMut<'_>) -> c_int {
    let Some(mut p) = params.find(c"algorithm-id") else {
        return 1;
    };
    let aid: Option<&'static [u8]> = ctx.and_then(|c| c.key()).and_then(|k| match k.alg {
        KeyAlg::MlDsa(MlDsaLevel::L44) => Some(&MLDSA44_AID[..]),
        KeyAlg::MlDsa(MlDsaLevel::L65) => Some(&MLDSA65_AID[..]),
        KeyAlg::MlDsa(MlDsaLevel::L87) => Some(&MLDSA87_AID[..]),
        _ => None,
    });
    // algorithm-id was requested but no ML-DSA key is bound: fail rather than
    // leave it unset.
    let Some(aid) = aid else {
        error!("ml-dsa get_ctx_params: algorithm-id needs a bound ML-DSA key");
        raise_error(
            PROV_R_INVALID_KEY,
            "ml-dsa get_ctx_params: algorithm-id needs a bound ML-DSA key",
        );
        return 0;
    };
    if !p.set_octet(aid) {
        return 0;
    }
    1
}

static MLDSA_SIG_GETTABLE_CTX_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"algorithm-id".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::END,
];

static MLDSA_SIG_SETTABLE_CTX_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(
        c"mu".as_ptr(),
        OSSL_PARAM_INTEGER,
        std::mem::size_of::<c_int>(),
    ),
    OSSL_PARAM::END,
];

pub static MLDSA_SIG_DISPATCH: [OSSL_DISPATCH; 9] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_NEWCTX,
        sig_newctx::<MlDsa> as ffi::SigNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_FREECTX,
        sig_freectx as ffi::SigFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        sig_digest_sign_init::<MlDsa> as ffi::SigDigestSignInitFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
        sig_digest_sign::<MlDsa> as ffi::SigSignFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
        sig_get_ctx_params::<MlDsa> as ffi::SigGetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        sig_gettable_ctx_params::<MlDsa> as ffi::SigGettableCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        sig_set_ctx_params::<MlDsa> as ffi::SigSetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        sig_settable_ctx_params::<MlDsa> as ffi::SigGettableCtxParamsFn
    ),
    OSSL_DISPATCH::END,
];

#[cfg(test)]
mod aid_tests {
    use super::*;
    use crate::sig::aid_der::{algid_oid, read_tlv};

    #[test]
    fn mldsa_aids_decode_to_expected_oids() {
        assert_eq!(algid_oid(&MLDSA44_AID), "2.16.840.1.101.3.4.3.17");
        assert_eq!(algid_oid(&MLDSA65_AID), "2.16.840.1.101.3.4.3.18");
        assert_eq!(algid_oid(&MLDSA87_AID), "2.16.840.1.101.3.4.3.19");
    }

    #[test]
    fn mldsa_aids_have_no_parameters() {
        for aid in [&MLDSA44_AID, &MLDSA65_AID, &MLDSA87_AID] {
            let (_, seq, _) = read_tlv(aid);
            let (_, _oid, after_oid) = read_tlv(seq);
            assert!(after_oid.is_empty(), "ML-DSA AID must have no parameters");
        }
    }
}
