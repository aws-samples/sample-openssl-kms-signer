//! Key algorithm model, digest names and KMS ARN validation.

use std::ffi::CStr;

// Key algorithm model
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum KmsKeyType {
    Rsa,
    Ec,
    Ed25519,
    MlDsa,
}

// ML-DSA parameter sets: the FIPS 204 (k, l) dimensions (4,4 / 6,5 / 8,7) as digits
pub const ML_DSA_44: i32 = 44;
pub const ML_DSA_65: i32 = 65;
pub const ML_DSA_87: i32 = 87;

// ML-DSA public key sizes in bits
pub const ML_DSA_44_PUB_KEY_BITS: i32 = 8 * 1312;
pub const ML_DSA_65_PUB_KEY_BITS: i32 = 8 * 1952;
pub const ML_DSA_87_PUB_KEY_BITS: i32 = 8 * 2592;

/// KMS-supported EC curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
    Secp256k1,
}

impl EcCurve {
    pub const ALL: [EcCurve; 4] = [
        EcCurve::P256,
        EcCurve::P384,
        EcCurve::P521,
        EcCurve::Secp256k1,
    ];

    pub fn bits(self) -> i32 {
        match self {
            EcCurve::P256 | EcCurve::Secp256k1 => 256,
            EcCurve::P384 => 384,
            EcCurve::P521 => 521,
        }
    }

    /// The digest KMS pairs with this curve.
    pub fn digest(self) -> KmsDigest {
        match self {
            EcCurve::P256 | EcCurve::Secp256k1 => KmsDigest::Sha256,
            EcCurve::P384 => KmsDigest::Sha384,
            EcCurve::P521 => KmsDigest::Sha512,
        }
    }

    pub fn security_bits(self) -> i32 {
        match self {
            EcCurve::P256 | EcCurve::Secp256k1 => 128,
            EcCurve::P384 => 192,
            EcCurve::P521 => 256,
        }
    }

    /// SEC 1 name (e.g. "prime256v1").
    pub fn sec_cname(self) -> &'static CStr {
        match self {
            EcCurve::P256 => c"prime256v1",
            EcCurve::P384 => c"secp384r1",
            EcCurve::P521 => c"secp521r1",
            EcCurve::Secp256k1 => c"secp256k1",
        }
    }

    /// [`Self::sec_cname`] as `&str`.
    pub fn sec_name(self) -> &'static str {
        self.sec_cname().to_str().unwrap_or("")
    }

    /// Maximum DER-encoded ECDSA signature size (what `ECDSA_size()` returns).
    pub fn max_sig_len(self) -> usize {
        match self {
            EcCurve::P256 | EcCurve::Secp256k1 => 72,
            EcCurve::P384 => 104,
            EcCurve::P521 => 139,
        }
    }

    /// NIST name (e.g. "P-256"); secp256k1 has none, so its SEC name.
    pub fn nist_name(self) -> &'static str {
        match self {
            EcCurve::P256 => "P-256",
            EcCurve::P384 => "P-384",
            EcCurve::P521 => "P-521",
            EcCurve::Secp256k1 => "secp256k1",
        }
    }

    /// Curve for a SEC 1 or NIST name; `None` if KMS does not support it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| name == c.sec_name() || name == c.nist_name())
    }
}

/// ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaLevel {
    L44,
    L65,
    L87,
}

impl MlDsaLevel {
    pub const ALL: [MlDsaLevel; 3] = [MlDsaLevel::L44, MlDsaLevel::L65, MlDsaLevel::L87];

    pub fn pub_key_bits(self) -> i32 {
        match self {
            MlDsaLevel::L44 => ML_DSA_44_PUB_KEY_BITS,
            MlDsaLevel::L65 => ML_DSA_65_PUB_KEY_BITS,
            MlDsaLevel::L87 => ML_DSA_87_PUB_KEY_BITS,
        }
    }

    pub fn sig_len(self) -> usize {
        match self {
            MlDsaLevel::L44 => ML_DSA_44_SIG_LEN,
            MlDsaLevel::L65 => ML_DSA_65_SIG_LEN,
            MlDsaLevel::L87 => ML_DSA_87_SIG_LEN,
        }
    }

    /// 44, 65 or 87, for messages.
    pub fn digits(self) -> i32 {
        match self {
            MlDsaLevel::L44 => ML_DSA_44,
            MlDsaLevel::L65 => ML_DSA_65,
            MlDsaLevel::L87 => ML_DSA_87,
        }
    }
}

/// KMS-supported RSA modulus sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaBits {
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl RsaBits {
    /// `None` unless `bits` is a size KMS issues.
    pub fn from_bits(bits: i32) -> Option<Self> {
        match bits {
            2048 => Some(RsaBits::Rsa2048),
            3072 => Some(RsaBits::Rsa3072),
            4096 => Some(RsaBits::Rsa4096),
            _ => None,
        }
    }

    pub fn bits(self) -> i32 {
        match self {
            RsaBits::Rsa2048 => 2048,
            RsaBits::Rsa3072 => 3072,
            RsaBits::Rsa4096 => 4096,
        }
    }

    /// Signature length: the modulus size in bytes.
    pub fn modulus_bytes(self) -> usize {
        self.bits() as usize / 8
    }

    pub fn security_bits(self) -> i32 {
        match self {
            RsaBits::Rsa2048 => 112,
            RsaBits::Rsa3072 => 128,
            RsaBits::Rsa4096 => 152,
        }
    }
}

/// Key algorithm with its size, curve or parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa(RsaBits),
    Ec(EcCurve),
    Ed25519,
    MlDsa(MlDsaLevel),
}

impl KeyAlg {
    pub fn kind(self) -> KmsKeyType {
        match self {
            KeyAlg::Rsa(_) => KmsKeyType::Rsa,
            KeyAlg::Ec(_) => KmsKeyType::Ec,
            KeyAlg::Ed25519 => KmsKeyType::Ed25519,
            KeyAlg::MlDsa(_) => KmsKeyType::MlDsa,
        }
    }

    /// Key size in bits (ML-DSA: public key size in bits).
    pub fn bits(self) -> i32 {
        match self {
            KeyAlg::Rsa(b) => b.bits(),
            KeyAlg::Ec(c) => c.bits(),
            KeyAlg::Ed25519 => 256,
            KeyAlg::MlDsa(l) => l.pub_key_bits(),
        }
    }

    /// Maximum signature length in bytes (EC: DER maximum; others exact).
    pub fn max_sig_len(self) -> usize {
        match self {
            KeyAlg::Rsa(b) => b.modulus_bytes(),
            KeyAlg::Ec(c) => c.max_sig_len(),
            KeyAlg::Ed25519 => ED25519_SIG_LEN,
            KeyAlg::MlDsa(l) => l.sig_len(),
        }
    }
}

// ML-DSA signature sizes in bytes (FIPS 204 Section 4 Table 2)
pub const ML_DSA_44_SIG_LEN: usize = 2420;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Ed25519 signature length in bytes (RFC 8032: fixed 64-byte signatures).
pub const ED25519_SIG_LEN: usize = 64;

/// AWS KMS maximum message size for MessageType::RAW in bytes
pub const KMS_RAW_MESSAGE_MAX: usize = 4096;

// Digest name matching - KMS supports only SHA-256/384/512.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KmsDigest {
    Sha256,
    Sha384,
    Sha512,
}

impl KmsDigest {
    pub const ALL: [KmsDigest; 3] = [KmsDigest::Sha256, KmsDigest::Sha384, KmsDigest::Sha512];

    /// Display name, e.g. "SHA-256".
    pub fn name(self) -> &'static str {
        match self {
            KmsDigest::Sha256 => "SHA-256",
            KmsDigest::Sha384 => "SHA-384",
            KmsDigest::Sha512 => "SHA-512",
        }
    }

    pub fn cname(self) -> &'static CStr {
        match self {
            KmsDigest::Sha256 => c"SHA256",
            KmsDigest::Sha384 => c"SHA384",
            KmsDigest::Sha512 => c"SHA512",
        }
    }

    pub fn size(self) -> usize {
        match self {
            KmsDigest::Sha256 => 32,
            KmsDigest::Sha384 => 48,
            KmsDigest::Sha512 => 64,
        }
    }
}

/// Returns true if `name` is a recognized alias for `digest`.
pub fn kms_digest_match(name: &str, digest: KmsDigest) -> bool {
    let aliases: [&str; 3] = match digest {
        KmsDigest::Sha256 => ["SHA256", "SHA2-256", "SHA-256"],
        KmsDigest::Sha384 => ["SHA384", "SHA2-384", "SHA-384"],
        KmsDigest::Sha512 => ["SHA512", "SHA2-512", "SHA-512"],
    };
    aliases.iter().any(|a| name.eq_ignore_ascii_case(a))
}

/// Returns true if `name` matches any supported KMS digest.
pub fn kms_is_supported_digest(name: &str) -> bool {
    KmsDigest::ALL
        .into_iter()
        .any(|d| kms_digest_match(name, d))
}

/// Error text listing the supported digests, built from `KmsDigest::ALL`.
pub fn unsupported_digest_msg() -> String {
    let names: Vec<&str> = KmsDigest::ALL.iter().map(|d| d.name()).collect();
    format!("KMS supports {} only", names.join(", "))
}

// KMS ARN check: structure and printable ASCII
// arn:<partition>:kms:<region>:<account-id>:key/<key-id>
// arn:<partition>:kms:<region>:<account-id>:alias/<alias-name>
// https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#key-id-key-ARN
pub fn validate_kms_arn_format(arn: &str) -> bool {
    if !arn.starts_with("arn:") {
        return false;
    }
    // No NUL, control, space or non-ASCII bytes in a key id.
    if !arn.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    // Exactly 6 colon-separated fields - extra colons are rejected.
    let fields: Vec<&str> = arn.split(':').collect();
    if fields.len() != 6 {
        return false;
    }
    // fields: [arn, partition, service, region, account, resource]
    if fields[2] != "kms" {
        return false;
    }
    if fields[1].is_empty() || fields[3].is_empty() || fields[4].is_empty() {
        return false;
    }
    let resource = fields[5];
    if let Some(id) = resource.strip_prefix("key/") {
        !id.is_empty()
    } else if let Some(name) = resource.strip_prefix("alias/") {
        !name.is_empty()
    } else {
        false
    }
}

// OpenSSL type-name mapping
/// Map a key algorithm to the OSSL_OBJECT_PARAM_DATA_TYPE name. C string
/// constants because these cross the C boundary in OSSL_PARAM entries.
pub fn key_type_to_ossl_name(alg: KeyAlg) -> &'static CStr {
    match alg {
        KeyAlg::Rsa(_) => c"RSA",
        KeyAlg::Ec(_) => c"EC",
        KeyAlg::Ed25519 => c"ED25519",
        KeyAlg::MlDsa(MlDsaLevel::L44) => c"ML-DSA-44",
        KeyAlg::MlDsa(MlDsaLevel::L65) => c"ML-DSA-65",
        KeyAlg::MlDsa(MlDsaLevel::L87) => c"ML-DSA-87",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{self, EVP_PKEY};
    use std::ffi::c_char;

    #[test]
    fn arn_valid_key_and_alias() {
        assert!(validate_kms_arn_format(
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        ));
        assert!(validate_kms_arn_format(
            "arn:aws:kms:us-east-1:123456789012:alias/ExampleAlias"
        ));
        // Other partitions are fine
        assert!(validate_kms_arn_format(
            "arn:aws-cn:kms:cn-north-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        ));
    }

    #[test]
    fn arn_invalid_shapes() {
        assert!(!validate_kms_arn_format(""));
        assert!(!validate_kms_arn_format("not-an-arn"));
        // wrong service
        assert!(!validate_kms_arn_format(
            "arn:aws:s3:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        ));
        // empty partition / region / account
        assert!(!validate_kms_arn_format("arn::kms:us-east-1:1:key/x"));
        assert!(!validate_kms_arn_format("arn:aws:kms::1:key/x"));
        assert!(!validate_kms_arn_format("arn:aws:kms:us-east-1::key/x"));
        // empty resource ids
        assert!(!validate_kms_arn_format("arn:aws:kms:us-east-1:1:key/"));
        assert!(!validate_kms_arn_format("arn:aws:kms:us-east-1:1:alias/"));
        // wrong resource kind
        assert!(!validate_kms_arn_format("arn:aws:kms:us-east-1:1:foo/x"));
        // too many fields
        assert!(!validate_kms_arn_format(
            "arn:aws:kms:us-east-1:1:key/x:extra"
        ));
        // NUL, control and non-ASCII characters
        assert!(!validate_kms_arn_format("arn:aws:kms:us-east-1:1:key/a\0b"));
    }

    #[test]
    fn digest_alias_matching() {
        for name in ["SHA256", "sha256", "SHA2-256", "SHA-256"] {
            assert!(kms_digest_match(name, KmsDigest::Sha256), "{name}");
        }
        for name in ["SHA384", "sha2-384", "SHA-384"] {
            assert!(kms_digest_match(name, KmsDigest::Sha384), "{name}");
        }
        for name in ["SHA512", "SHA2-512", "sha-512"] {
            assert!(kms_digest_match(name, KmsDigest::Sha512), "{name}");
        }
        // Cross-matches and unsupported digests must fail
        assert!(!kms_digest_match("SHA256", KmsDigest::Sha384));
        assert!(!kms_is_supported_digest("SHA1"));
        assert!(!kms_is_supported_digest("SHA3-256"));
        assert!(!kms_is_supported_digest(""));
    }

    #[test]
    fn digest_sizes() {
        assert_eq!(KmsDigest::Sha256.size(), 32);
        assert_eq!(KmsDigest::Sha384.size(), 48);
        assert_eq!(KmsDigest::Sha512.size(), 64);
    }

    #[test]
    fn ecdsa_der_max_sizes_match_openssl_ecdsa_size() {
        assert_eq!(EcCurve::P256.max_sig_len(), 72);
        assert_eq!(EcCurve::Secp256k1.max_sig_len(), 72);
        assert_eq!(EcCurve::P384.max_sig_len(), 104);
        assert_eq!(EcCurve::P521.max_sig_len(), 139);
    }

    /// Checks `EcCurve::max_sig_len` against the maximum ECDSA
    /// signature size the linked libcrypto reports (`EVP_PKEY_get_size`).
    mod ecdsa_size_ffi {
        use super::*;
        use std::ffi::{c_int, c_void};

        // Non-deprecated EVP API only (no EC_KEY_* / ECDSA_size), so this
        // also links against a libcrypto built with `no-deprecated`.
        unsafe extern "C" {
            fn EVP_PKEY_Q_keygen(
                libctx: *mut c_void,
                propq: *const c_char,
                ty: *const c_char,
                ...
            ) -> *mut EVP_PKEY;
            fn EVP_PKEY_get_size(pkey: *const EVP_PKEY) -> c_int;
        }

        /// libcrypto's maximum ECDSA (DER) signature size for `curve` - the
        /// value `EVP_PKEY_get_size` reports for an EC key, same as the
        /// deprecated `ECDSA_size`.
        fn openssl_ecdsa_size(curve: &CStr) -> usize {
            unsafe {
                let key = EVP_PKEY_Q_keygen(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    c"EC".as_ptr(),
                    curve.as_ptr(),
                );
                assert!(!key.is_null(), "EC keygen failed for {curve:?}");
                let size = EVP_PKEY_get_size(key);
                ffi::EVP_PKEY_free(key);
                assert!(size > 0, "EVP_PKEY_get_size returned {size} for {curve:?}");
                size as usize
            }
        }

        #[test]
        fn table_matches_libcrypto_ecdsa_size() {
            for (curve, name) in [
                (EcCurve::P256, c"P-256"),
                (EcCurve::Secp256k1, c"secp256k1"),
                (EcCurve::P384, c"P-384"),
                (EcCurve::P521, c"P-521"),
            ] {
                assert_eq!(curve.max_sig_len(), openssl_ecdsa_size(name), "{name:?}");
            }
        }
    }

    #[test]
    fn mldsa_signature_lengths_fips204() {
        assert_eq!(MlDsaLevel::L44.sig_len(), 2420);
        assert_eq!(MlDsaLevel::L65.sig_len(), 3309);
        assert_eq!(MlDsaLevel::L87.sig_len(), 4627);
    }

    #[test]
    fn per_curve_digest_sizes() {
        assert_eq!(EcCurve::P256.digest().size(), 32);
        assert_eq!(EcCurve::Secp256k1.digest().size(), 32);
        assert_eq!(EcCurve::P384.digest().size(), 48);
        assert_eq!(EcCurve::P521.digest().size(), 64);
    }

    #[test]
    fn ossl_type_names() {
        assert_eq!(key_type_to_ossl_name(KeyAlg::Rsa(RsaBits::Rsa2048)), c"RSA");
        assert_eq!(key_type_to_ossl_name(KeyAlg::Ec(EcCurve::P256)), c"EC");
        assert_eq!(key_type_to_ossl_name(KeyAlg::Ed25519), c"ED25519");
        assert_eq!(
            key_type_to_ossl_name(KeyAlg::MlDsa(MlDsaLevel::L65)),
            c"ML-DSA-65"
        );
    }
}
