//! Ed25519 signature (pure Ed25519 only).

use std::ffi::c_int;
use std::sync::Arc;

use crate::common::{ED25519_SIG_LEN, KmsKeyType, raise_error};
use crate::ctx::KmsKey;
use crate::ffi::{
    self, OSSL_DISPATCH, OSSL_PARAM, OSSL_PARAM_OCTET_STRING, OSSL_PARAM_UTF8_STRING,
    PROV_R_FAILED_TO_GET_PARAMETER, PROV_R_INVALID_DIGEST, PROV_R_NOT_SUPPORTED,
};
use crate::params::{Params, ParamsMut};
use crate::sig::{
    AlgState, KmsSigCtx, OneShot, SigAlg, has_key, init_key, reject_oversize_raw, sig_digest_sign,
    sig_digest_sign_init, sig_freectx, sig_get_ctx_params, sig_gettable_ctx_params, sig_newctx,
    sig_set_ctx_params, sig_settable_ctx_params,
};
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use tracing::{debug, error};

/// Pure Ed25519 for the shared signature callbacks in `crate::sig`.
pub(crate) struct Ed25519;

impl SigAlg for Ed25519 {
    const NAME: &'static str = "ED25519";
    const KEY_TYPE: KmsKeyType = KmsKeyType::Ed25519;
    const GETTABLE: &'static [OSSL_PARAM] = &ED25519_SIG_GETTABLE_CTX_PARAMS;
    const SETTABLE: &'static [OSSL_PARAM] = &ED25519_SIG_SETTABLE_CTX_PARAMS;
    const USES_CTX: bool = false;

    fn new_state() -> AlgState {
        AlgState::Ed25519
    }
    /// The params do not depend on the context, so `ctx` is not used.
    fn set_params(_ctx: Option<&mut KmsSigCtx>, params: Option<Params<'_>>) -> c_int {
        ed25519_set_ctx_params_inner(params)
    }
    /// Only algorithm-id, which is the same for every key, so `ctx` is not used.
    fn get_params(_ctx: Option<&KmsSigCtx>, mut params: ParamsMut<'_>) -> c_int {
        if let Some(mut p) = params.find(c"algorithm-id")
            && !p.set_octet(&ED25519_AID)
        {
            return 0;
        }
        1
    }
    /// Pure Ed25519 takes no external digest.
    fn digest_init(_ctx: &mut KmsSigCtx, mdname: &str) -> c_int {
        if !mdname.is_empty() {
            error!(
                "ed25519 digest sign init: explicit digest '{mdname}' not allowed for pure Ed25519"
            );
            raise_error(
                PROV_R_INVALID_DIGEST,
                "Explicit digest not allowed with EdDSA operations",
            );
            return 0;
        }
        1
    }
    /// The key check comes before the digest check.
    fn digest_sign_init(
        ctx: &mut KmsSigCtx,
        mdname: &str,
        key: Option<Arc<KmsKey>>,
        params: Option<Params<'_>>,
    ) -> c_int {
        if !has_key::<Self>(ctx, key.as_ref()) || Self::digest_init(ctx, mdname) == 0 {
            return 0;
        }
        if key.is_some() {
            debug!("ED25519 signature sign_init");
        }
        init_key::<Self>(ctx, key, params)
    }
}

/// Pure Ed25519 only: the raw message goes to KMS.
impl OneShot for Ed25519 {
    const SPEC: SigningAlgorithmSpec = SigningAlgorithmSpec::Ed25519Sha512;

    type Info = ();

    fn check(_key: &KmsKey) -> Option<((), usize)> {
        Some(((), ED25519_SIG_LEN))
    }

    fn message(
        _ctx: &KmsSigCtx,
        _key: &KmsKey,
        _info: &(),
        tbs: &[u8],
    ) -> Option<(Vec<u8>, MessageType)> {
        reject_oversize_raw(tbs.len()).then(|| (tbs.to_vec(), MessageType::Raw))
    }
}

static ED25519_AID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// Apply ED25519 settable params (only `instance`); 1 if `params` is None.
fn ed25519_set_ctx_params_inner(params: Option<Params<'_>>) -> c_int {
    let Some(params) = params else {
        return 1;
    };

    // Only pure Ed25519 is supported - reject all other instances.
    if let Some(p) = params.find(c"instance") {
        let mut buf = [0u8; 64];
        let Some(instance) = p.get_utf8(&mut buf) else {
            error!("ed25519 set_ctx_params: failed to read 'instance' as a UTF-8 string");
            raise_error(PROV_R_FAILED_TO_GET_PARAMETER, "cannot read instance");
            return 0;
        };
        if !instance.eq_ignore_ascii_case("ed25519") {
            error!("ed25519 set_ctx_params: unsupported instance '{instance}' (only pure Ed25519)");
            raise_error(
                PROV_R_NOT_SUPPORTED,
                &format!("only pure Ed25519 is supported (got {instance})"),
            );
            return 0;
        }
        debug!("ed25519 param: instance={instance}");
    }

    1
}

static ED25519_SIG_GETTABLE_CTX_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"algorithm-id".as_ptr(), OSSL_PARAM_OCTET_STRING, 0),
    OSSL_PARAM::END,
];

static ED25519_SIG_SETTABLE_CTX_PARAMS: [OSSL_PARAM; 2] = [
    OSSL_PARAM::template(c"instance".as_ptr(), OSSL_PARAM_UTF8_STRING, 0),
    OSSL_PARAM::END,
];

pub static ED25519_SIG_DISPATCH: [OSSL_DISPATCH; 9] = [
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_NEWCTX,
        sig_newctx::<Ed25519> as ffi::SigNewctxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_FREECTX,
        sig_freectx as ffi::SigFreectxFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        sig_digest_sign_init::<Ed25519> as ffi::SigDigestSignInitFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_DIGEST_SIGN,
        sig_digest_sign::<Ed25519> as ffi::SigSignFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
        sig_get_ctx_params::<Ed25519> as ffi::SigGetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        sig_gettable_ctx_params::<Ed25519> as ffi::SigGettableCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        sig_set_ctx_params::<Ed25519> as ffi::SigSetCtxParamsFn
    ),
    dispatch_entry!(
        ffi::OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        sig_settable_ctx_params::<Ed25519> as ffi::SigGettableCtxParamsFn
    ),
    OSSL_DISPATCH::END,
];

#[cfg(test)]
mod aid_tests {
    use super::*;
    use crate::sig::aid_der::{algid_oid, read_tlv};

    // 1.3.101.112 = id-Ed25519, no parameters (RFC 8410).
    #[test]
    fn ed25519_aid_decodes_to_expected_oid() {
        assert_eq!(algid_oid(&ED25519_AID), "1.3.101.112");
        let (_, seq, _) = read_tlv(&ED25519_AID);
        let (_, _oid, after_oid) = read_tlv(seq);
        assert!(after_oid.is_empty(), "Ed25519 AID must have no parameters");
    }
}
