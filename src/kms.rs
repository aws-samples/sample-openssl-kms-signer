//! AWS KMS integration - all AWS SDK for Rust usage is isolated here.
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use aws_config::timeout::TimeoutConfig;
use aws_config::{AppName, BehaviorVersion};
use aws_sdk_kms::Client;
use aws_sdk_kms::error::{DisplayErrorContext, ProvideErrorMetadata};
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{KeyState, KeyUsageType, MessageType, SigningAlgorithmSpec};

use crate::common::{EcCurve, KeyAlg, MlDsaLevel, RsaBits};
use tracing::debug;

/// Map a KMS KeySpec wire string to the key algorithm. Pure function so
/// the mapping is unit-testable without a client.
pub fn spec_to_alg(spec: &str) -> Result<KeyAlg, String> {
    Ok(match spec {
        "RSA_2048" => KeyAlg::Rsa(RsaBits::Rsa2048),
        "RSA_3072" => KeyAlg::Rsa(RsaBits::Rsa3072),
        "RSA_4096" => KeyAlg::Rsa(RsaBits::Rsa4096),
        "ECC_NIST_P256" => KeyAlg::Ec(EcCurve::P256),
        "ECC_NIST_P384" => KeyAlg::Ec(EcCurve::P384),
        "ECC_NIST_P521" => KeyAlg::Ec(EcCurve::P521),
        "ECC_SECG_P256K1" => KeyAlg::Ec(EcCurve::Secp256k1),
        "ECC_NIST_EDWARDS25519" => KeyAlg::Ed25519,
        "ML_DSA_44" => KeyAlg::MlDsa(MlDsaLevel::L44),
        "ML_DSA_65" => KeyAlg::MlDsa(MlDsaLevel::L65),
        "ML_DSA_87" => KeyAlg::MlDsa(MlDsaLevel::L87),
        other => return Err(format!("Unsupported KMS key spec: {other}")),
    })
}

/// AWS KMS client wrapper: a private tokio runtime plus an SDK client, both
/// built on the first KMS call, used to make KMS API calls behind `block_on`.
pub struct KmsClient {
    rt: OnceLock<tokio::runtime::Runtime>,
    /// Held while `rt` is built, so two threads do not both build one.
    rt_init: Mutex<()>,
    client: OnceLock<Client>,
}

/// Per-attempt timeout for a KMS API call
/// (override: `KMS_SIGNER_ATTEMPT_TIMEOUT_SECS`).
const KMS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Overall timeout for a KMS API call, across all retry attempts
/// (retries are governed by the standard AWS_MAX_ATTEMPTS / AWS_RETRY_MODE;
/// override: `KMS_SIGNER_OPERATION_TIMEOUT_SECS`).
const KMS_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

const ENV_ATTEMPT_TIMEOUT: &str = "KMS_SIGNER_ATTEMPT_TIMEOUT_SECS";
const ENV_OPERATION_TIMEOUT: &str = "KMS_SIGNER_OPERATION_TIMEOUT_SECS";

/// Accepted override range in whole seconds.
const TIMEOUT_SECS_RANGE: std::ops::RangeInclusive<u64> = 1..=3600;

/// Parse a timeout override.
fn parse_timeout_secs(
    name: &str,
    value: Option<&str>,
    default: Duration,
) -> Result<Duration, String> {
    let Some(raw) = value else {
        return Ok(default);
    };
    match raw.trim().parse::<u64>() {
        Ok(secs) if TIMEOUT_SECS_RANGE.contains(&secs) => Ok(Duration::from_secs(secs)),
        _ => Err(format!(
            "{name}='{raw}' is invalid: expected an integer from {} to {} (seconds)",
            TIMEOUT_SECS_RANGE.start(),
            TIMEOUT_SECS_RANGE.end()
        )),
    }
}

/// Per-attempt (10 s) and overall (30 s) limits for every KMS call. Settings
/// we don't set, like the SDK's 3.1 s connect timeout, keep their defaults.
fn kms_timeout_config() -> Result<TimeoutConfig, String> {
    let env = |name: &str| std::env::var(name).ok();
    timeout_config_from(
        env(ENV_ATTEMPT_TIMEOUT).as_deref(),
        env(ENV_OPERATION_TIMEOUT).as_deref(),
    )
}

/// Pure builder behind `kms_timeout_config`.
fn timeout_config_from(
    attempt: Option<&str>,
    operation: Option<&str>,
) -> Result<TimeoutConfig, String> {
    let attempt = parse_timeout_secs(ENV_ATTEMPT_TIMEOUT, attempt, KMS_ATTEMPT_TIMEOUT)?;
    let operation = parse_timeout_secs(ENV_OPERATION_TIMEOUT, operation, KMS_OPERATION_TIMEOUT)?;
    debug!(
        attempt_secs = attempt.as_secs(),
        operation_secs = operation.as_secs(),
        "KMS call timeouts"
    );
    Ok(TimeoutConfig::builder()
        .operation_attempt_timeout(attempt)
        .operation_timeout(operation)
        .build())
}

fn format_sdk_error<E>(op: &str, key_id: &str, err: &aws_sdk_kms::error::SdkError<E>) -> String
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
{
    // Prefer the service error code (exception name) + message, formatted as
    // "[ExceptionName] for <key>: <message>".
    if let Some(svc) = err.as_service_error() {
        let code = svc.code().unwrap_or("UnknownError");
        let msg = svc.message().unwrap_or("");
        format!("KMS {op} [{code}] for {key_id}: {msg}")
    } else {
        format!("KMS {op} for {key_id}: {}", DisplayErrorContext(err))
    }
}

impl KmsClient {
    pub fn new() -> Self {
        KmsClient {
            rt: OnceLock::new(),
            rt_init: Mutex::new(()),
            client: OnceLock::new(),
        }
    }

    /// Build the tokio runtime on first use. Fails (without caching) if it
    /// cannot be built.
    fn runtime(&self) -> Result<&tokio::runtime::Runtime, String> {
        if let Some(rt) = self.rt.get() {
            return Ok(rt);
        }
        let _building = self.rt_init.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(rt) = self.rt.get() {
            return Ok(rt);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create tokio runtime: {e}"))?;
        Ok(self.rt.get_or_init(|| rt))
    }

    /// Lazily build the SDK client. Fails (without caching) if a timeout
    /// override is invalid, so every KMS call reports the misconfiguration.
    fn client(&self) -> Result<&Client, String> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let rt = self.runtime()?;
        let timeouts = kms_timeout_config()?;
        Ok(self.client.get_or_init(|| {
            debug!("Building AWS SDK config (one-time)");
            let config = rt.block_on(async {
                let mut loader =
                    aws_config::defaults(BehaviorVersion::latest()).timeout_config(timeouts);
                // Appended to the default User-Agent as "app/<value>"
                // Derived from the crate name so it tracks package renames;
                // AppName::new validates the value, and on the (unexpected)
                // Err we skip setting it - the UA suffix is cosmetic, so this
                // is non-fatal and only logged at debug level.
                match AppName::new(format!(
                    "{}#{}",
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION")
                )) {
                    Ok(app_name) => loader = loader.app_name(app_name),
                    Err(e) => debug!("invalid AppName; skipping user-agent suffix: {e}"),
                }
                loader.load().await
            });
            debug!(region = ?config.region(), "AWS SDK config built (one-time)");
            Client::new(&config)
        }))
    }

    /// DescribeKey: resolve key type/size/curve and validate that the key is
    /// Enabled with SIGN_VERIFY usage. KeySpec is validated via spec_to_alg.
    /// Used by the store-loader path (ARN-path)
    pub fn describe_key(&self, key_id: &str) -> Result<KeyAlg, String> {
        // NOTE: resolve the client (which may block_on the one-time config
        // load inside get_or_init) BEFORE the outer block_on below - the two
        // block_ons must stay sequential on this runtime. Never move
        // self.client() inside the future (runtime-within-runtime panic).
        let client = self.client()?;
        let result = self
            .runtime()?
            .block_on(client.describe_key().key_id(key_id).send())
            .map_err(|e| format_sdk_error("DescribeKey", key_id, &e))?; // API call error caught here

        let meta = result
            .key_metadata()
            .ok_or_else(|| format!("KMS DescribeKey for {key_id}: empty key metadata"))?;

        match meta.key_state() {
            Some(KeyState::Enabled) => {}
            other => {
                let state = other.map(|s| s.as_str()).unwrap_or("<unknown>");
                return Err(format!("KMS key is not enabled (current state: {state})"));
            }
        }

        match meta.key_usage() {
            Some(KeyUsageType::SignVerify) => {}
            other => {
                let usage = other.map(|u| u.as_str()).unwrap_or("<unknown>");
                return Err(format!("KMS key usage is '{usage}', expected SIGN_VERIFY"));
            }
        }

        let Some(spec) = meta.key_spec() else {
            return Err(format!(
                "KMS DescribeKey for {key_id}: key metadata has no key spec"
            ));
        };

        spec_to_alg(spec.as_str())
    }

    /// GetPublicKey: fetch the SubjectPublicKeyInfo DER.
    pub fn get_public_key(&self, key_id: &str) -> Result<Vec<u8>, String> {
        // NOTE: resolve the client (which may block_on the one-time config
        // load inside get_or_init) BEFORE the outer block_on below - the two
        // block_ons must stay sequential on this runtime. Never move
        // self.client() inside the future (runtime-within-runtime panic).
        let client = self.client()?;
        let result = self
            .runtime()?
            .block_on(client.get_public_key().key_id(key_id).send())
            .map_err(|e| format_sdk_error("GetPublicKey", key_id, &e))?; // API call error caught here

        let der = result
            .public_key()
            .map(|b| b.as_ref().to_vec())
            .unwrap_or_default();
        if der.is_empty() {
            return Err(format!(
                "KMS GetPublicKey for {key_id} returned an empty public key"
            ));
        }
        Ok(der)
    }

    /// Sign: execute the KMS Sign call and return the raw signature bytes.
    pub fn sign(
        &self,
        key_id: &str,
        message: &[u8],
        msg_type: MessageType,
        algorithm: SigningAlgorithmSpec,
    ) -> Result<Vec<u8>, String> {
        // NOTE: resolve the client (which may block_on the one-time config
        // load inside get_or_init) BEFORE the outer block_on below - the two
        // block_ons must stay sequential on this runtime. Never move
        // self.client() inside the future (runtime-within-runtime panic).
        let client = self.client()?;
        let result = self
            .runtime()?
            .block_on(
                client
                    .sign()
                    .key_id(key_id)
                    .message(Blob::new(message))
                    .message_type(msg_type)
                    .signing_algorithm(algorithm)
                    .send(),
            )
            .map_err(|e| format_sdk_error("Sign", key_id, &e))?; // API call error caught here

        let sig = result
            .signature()
            .map(|b| b.as_ref().to_vec())
            .unwrap_or_default();
        if sig.is_empty() {
            return Err(format!("KMS Sign for {key_id} returned an empty signature"));
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        KmsKeyType, ML_DSA_44, ML_DSA_44_PUB_KEY_BITS, ML_DSA_65, ML_DSA_65_PUB_KEY_BITS,
        ML_DSA_87, ML_DSA_87_PUB_KEY_BITS,
    };

    /// Every KMS failure a user sees is formatted here. A non-service error
    /// (no response: construction, dispatch, timeout, credentials) must name
    /// the operation and key and carry the underlying cause.
    #[test]
    fn format_sdk_error_non_service_includes_op_key_and_cause() {
        use aws_sdk_kms::{error::SdkError, operation::sign::SignError};
        let e: SdkError<SignError> = SdkError::construction_failure("boom-cause");
        let s = format_sdk_error("Sign", "arn:aws:kms:r:1:key/x", &e);
        assert!(s.starts_with("KMS Sign for arn:aws:kms:r:1:key/x: "), "{s}");
        assert!(s.contains("boom-cause"), "underlying cause missing: {s}");
    }

    #[test]
    fn spec_mapping_all_supported() {
        let cases: [(&str, KmsKeyType, i32, i32, Option<&str>); 11] = [
            ("RSA_2048", KmsKeyType::Rsa, 2048, 0, None),
            ("RSA_3072", KmsKeyType::Rsa, 3072, 0, None),
            ("RSA_4096", KmsKeyType::Rsa, 4096, 0, None),
            ("ECC_NIST_P256", KmsKeyType::Ec, 256, 0, Some("prime256v1")),
            ("ECC_NIST_P384", KmsKeyType::Ec, 384, 0, Some("secp384r1")),
            ("ECC_NIST_P521", KmsKeyType::Ec, 521, 0, Some("secp521r1")),
            ("ECC_SECG_P256K1", KmsKeyType::Ec, 256, 0, Some("secp256k1")),
            ("ECC_NIST_EDWARDS25519", KmsKeyType::Ed25519, 256, 0, None),
            (
                "ML_DSA_44",
                KmsKeyType::MlDsa,
                ML_DSA_44_PUB_KEY_BITS,
                ML_DSA_44,
                None,
            ),
            (
                "ML_DSA_65",
                KmsKeyType::MlDsa,
                ML_DSA_65_PUB_KEY_BITS,
                ML_DSA_65,
                None,
            ),
            (
                "ML_DSA_87",
                KmsKeyType::MlDsa,
                ML_DSA_87_PUB_KEY_BITS,
                ML_DSA_87,
                None,
            ),
        ];
        for (spec, key_type, size, kl, curve) in cases {
            let alg = spec_to_alg(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
            assert_eq!(alg.kind(), key_type, "{spec}");
            assert_eq!(alg.bits(), size, "{spec}");
            let (have_kl, have_curve) = match alg {
                KeyAlg::MlDsa(l) => (l.digits(), None),
                KeyAlg::Ec(c) => (0, Some(c.sec_name())),
                _ => (0, None),
            };
            assert_eq!(have_kl, kl, "{spec}");
            assert_eq!(have_curve, curve, "{spec}");
        }
    }

    #[test]
    fn kms_timeouts_default_when_unset() {
        let cfg = timeout_config_from(None, None).unwrap();
        assert_eq!(cfg.operation_attempt_timeout(), Some(KMS_ATTEMPT_TIMEOUT));
        assert_eq!(cfg.operation_timeout(), Some(KMS_OPERATION_TIMEOUT));
        assert!(KMS_ATTEMPT_TIMEOUT < KMS_OPERATION_TIMEOUT);
    }

    #[test]
    fn timeout_config_from_parses_overrides() {
        let cfg = timeout_config_from(Some("5"), Some(" 120 ")).unwrap();
        assert_eq!(
            cfg.operation_attempt_timeout(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(cfg.operation_timeout(), Some(Duration::from_secs(120)));
    }

    #[test]
    fn kms_timeouts_invalid_values_are_rejected() {
        let d = Duration::from_secs(7);
        for bad in [
            "",
            "0",
            "-1",
            "abc",
            "1.5",
            "10s",
            "3601",
            "99999999999999999999",
        ] {
            let err = parse_timeout_secs("X", Some(bad), d).unwrap_err();
            assert!(
                err.contains("X=") && err.contains("1 to 3600"),
                "{bad:?}: {err}"
            );
        }
        assert_eq!(
            parse_timeout_secs("X", Some("1"), d),
            Ok(Duration::from_secs(1))
        );
        assert_eq!(
            parse_timeout_secs("X", Some("3600"), d),
            Ok(Duration::from_secs(3600))
        );
        // Either variable being invalid fails the whole config.
        assert!(timeout_config_from(Some("0"), None).is_err());
        assert!(timeout_config_from(None, Some("abc")).is_err());
    }

    #[test]
    fn spec_mapping_rejects_unsupported() {
        for spec in ["SYMMETRIC_DEFAULT", "HMAC_256", "SM2", ""] {
            let err = spec_to_alg(spec).unwrap_err();
            assert!(err.contains("Unsupported KMS key spec"), "{spec}: {err}");
        }
    }
}
