//! Local rejections: each asserts the provider refuses bad
//! input BEFORE any KMS call, and checks the specific reason in stderr.

use crate::common::*;

// OpenSSL's decoder reports every one of these as the same generic error.
#[test]
fn pem_body_with_garbage_spki_rejected() {
    let dir = scratch("badspki");
    // A DER KmsKeyReference whose publicKey slot is not a valid SPKI.
    let body = kmssigner::asn1::encode_current(FAKE_ARN, b"\x30\x03\x02\x01\x01");
    let pem = write_kms_pem(&dir, "badspki", &body);
    let out = pkey_on_pem_logged(&pem, &["-text", "-noout"]);
    assert_local_reject(&out, "could not determine key type", "garbage SPKI");
}

#[test]
fn pem_with_invalid_arn_rejected() {
    let dir = scratch("badarn");
    // A well-formed DER KmsKeyReference carrying a real SPKI but a bogus ARN:
    // this must be rejected by ARN validation (not by DER parsing).
    let der = fixture_spki_der("ed25519");
    let body = kmssigner::asn1::encode_current("arn:bad", &der);
    let pem = write_kms_pem(&dir, "badarn", &body);
    let out = pkey_on_pem_logged(&pem, &["-text", "-noout"]);
    assert_local_reject(&out, "invalid KMS ARN: arn:bad", "invalid embedded ARN");
}

#[test]
fn oversized_pem_body_rejected() {
    let dir = scratch("bigbody");
    // >8KB body must be refused by the decoder guard, before DER parsing.
    let body = vec![0xA5u8; 9000];
    let pem = write_kms_pem(&dir, "big", &body);
    let out = pkey_on_pem_logged(&pem, &["-text", "-noout"]);
    assert_local_reject(&out, "PEM body too large", ">8KB PEM body");
}

/// A structurally valid PEM whose format version is unknown is refused: the
/// decoder only accepts the versions it understands. 65535 is a multi-byte
/// DER INTEGER (`02 03 00 ff ff`).
#[test]
fn pem_with_unsupported_version_rejected() {
    let dir = scratch("pem_bad_version");
    let der = fixture_spki_der("ed25519");
    let body = kmssigner::asn1::encode_kms_key_reference(65535, FAKE_ARN, &der);
    let pem = write_kms_pem(&dir, "v65535", &body);
    let out = pkey_on_pem_logged(&pem, &["-text", "-noout"]);
    assert_local_reject(
        &out,
        "unsupported KMS KEY version 65535",
        "version-65535 PEM",
    );
}

// Signing-policy rejections

#[test]
fn ec_curve_digest_mismatch_rejected_locally() {
    let dir = scratch("ec_mismatch");
    let pem = fixture("ec_p256");
    let msg = write_input(&dir, "msg.txt", b"hello");
    let out = sign_with_pem(&dir, &pem, &msg, &["-rawin", "-digest", "sha384"]);
    assert_local_reject(&out, "P-256 requires SHA256", "P-256 + sha384");
}

/// Pure Ed25519 and ML-DSA take no external digest. `pkeyutl` refuses
/// `-digest` for them itself, so this goes through `dgst -sign`.
#[test]
fn explicit_digest_rejected_for_digestless_keys() {
    for (key, needle) in [
        (
            "ed25519",
            "Explicit digest not allowed with EdDSA operations",
        ),
        (
            "mldsa_65",
            "Explicit digest not supported for ML-DSA operations",
        ),
    ] {
        let dir = scratch(&format!("digest_{key}"));
        let pem = fixture(key);
        let msg = write_input(&dir, "msg.txt", b"hello");
        let out = openssl(&[
            "dgst",
            "-sha256",
            "-sign",
            pem.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
            "-provider",
            "default",
            msg.to_str().expect("non-UTF-8 temp path"),
        ]);
        assert_local_reject(&out, needle, key);
    }
}

/// KMS Sign rejects an empty message; the provider refuses it locally first.
/// On OpenSSL 3.x the `pkeyutl` CLI itself refuses an empty `-rawin` file
/// ("Could not allocate 0 bytes ...") before any provider runs - the empty-file
/// pass-through was added in 4.0.0 - so the provider's own check is only
/// reachable through the CLI on 4.x.
#[test]
fn empty_raw_message_rejected_locally() {
    let dir = scratch("empty_msg");
    let pem = fixture("ed25519");
    let empty = write_input(&dir, "empty.bin", b"");
    let out = sign_with_pem(&dir, &pem, &empty, &["-rawin"]);
    if openssl_major_version() >= 4 {
        assert_local_reject(
            &out,
            "requires a non-empty message",
            "empty Ed25519 message",
        );
    } else {
        assert_local_reject(
            &out,
            "Could not allocate 0 bytes",
            "empty message (3.x CLI)",
        );
    }
}

/// Only pure Ed25519 is supported.
#[test]
fn ed25519ph_instance_rejected() {
    let dir = scratch("ed25519ph");
    let pem = fixture("ed25519");
    let msg = write_input(&dir, "msg.txt", b"hello");
    let out = sign_with_pem(
        &dir,
        &pem,
        &msg,
        &["-rawin", "-pkeyopt", "instance:Ed25519ph"],
    );
    assert_local_reject(&out, "only pure Ed25519 is supported", "instance:Ed25519ph");
}

#[test]
fn ed25519_oversize_message_rejected_locally() {
    let dir = scratch("ed_big");
    let pem = fixture("ed25519");
    let big = write_input(&dir, "big.bin", &[0x5au8; 5000]);
    let out = sign_with_pem(&dir, &pem, &big, &["-rawin"]);
    assert_local_reject(
        &out,
        "message exceeds 4096 byte KMS limit",
        "5000-byte Ed25519",
    );
}

#[test]
fn mldsa_mu_wrong_size_rejected_locally() {
    let dir = scratch("mu_bad");
    let pem = fixture("mldsa_65");
    let msg = write_input(&dir, "m10.bin", &[0u8; 10]);
    let out = sign_with_pem(&dir, &pem, &msg, &["-rawin", "-pkeyopt", "mu:1"]);
    assert_local_reject(
        &out,
        "EXTERNAL_MU requires exactly 64-byte mu",
        "10-byte mu",
    );
}

#[test]
fn rsa_pss_bad_saltlen_rejected() {
    let dir = scratch("pss_salt");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello");
    for (saltlen, needle) in [
        ("20", "KMS requires salt length = digest length"),
        ("33", "KMS requires salt length = digest length"),
        ("0", "KMS only supports salt length = digest length"),
        ("max", "KMS only supports salt length = digest length"),
        ("-3", "KMS only supports salt length = digest length"),
        ("auto", "KMS only supports salt length = digest length"),
        ("-2", "KMS only supports salt length = digest length"),
        ("32abc", "invalid RSA PSS salt length"),
    ] {
        let salt_opt = format!("rsa_pss_saltlen:{saltlen}");
        let out = sign_with_pem(
            &dir,
            &pem,
            &msg,
            &[
                "-rawin",
                "-digest",
                "sha256",
                "-pkeyopt",
                "rsa_padding_mode:pss",
                "-pkeyopt",
                &salt_opt,
            ],
        );
        assert_local_reject(&out, needle, &format!("saltlen {saltlen}"));
    }
}

#[test]
fn rsa_pss_mgf1_mismatch_rejected() {
    let dir = scratch("mgf1");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello");
    let out = sign_with_pem(
        &dir,
        &pem,
        &msg,
        &[
            "-rawin",
            "-digest",
            "sha256",
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_mgf1_md:sha512",
        ],
    );
    assert_local_reject(
        &out,
        "MGF1 digest = signing digest",
        "MGF1 != signing digest",
    );
}

#[test]
fn rsa_pss_mgf1_before_digest_mismatch_rejected() {
    let dir = scratch("pss_mgf1_order");
    let pem = fixture("rsa_2048");
    // A 32-byte precomputed digest without -rawin takes the SIGN path.
    let digest = write_input(&dir, "d32.bin", &[0u8; 32]);
    let out = sign_with_pem(
        &dir,
        &pem,
        &digest,
        &[
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_mgf1_md:sha512",
            "-pkeyopt",
            "digest:sha256",
        ],
    );
    assert_local_reject(
        &out,
        "MGF1 digest = signing digest",
        "mgf1:sha512 before digest:sha256",
    );
}

#[test]
fn precomputed_digest_length_mismatch_rejected() {
    let dir = scratch("precomp");
    let pem = fixture("rsa_2048");
    let d48 = write_input(&dir, "d48.bin", &[0u8; 48]);
    let out = sign_with_pem(&dir, &pem, &d48, &["-pkeyopt", "digest:sha256"]);
    assert_local_reject(
        &out,
        "does not match configured digest",
        "48-byte input under digest:sha256",
    );
}

/// PSS options are checked whatever their order, including on the
/// precomputed-digest path with no `digest` option.
#[test]
fn rsa_pss_options_rejected_in_any_order() {
    let dir = scratch("pss_order");
    let pem = fixture("rsa_2048");
    let d32 = write_input(&dir, "d32.bin", &[0u8; 32]);
    for (opts, needle) in [
        (
            ["rsa_pss_saltlen:20", "rsa_padding_mode:pss"],
            "KMS requires salt length = digest length",
        ),
        (
            ["rsa_padding_mode:pss", "rsa_pss_saltlen:20"],
            "KMS requires salt length = digest length",
        ),
        (
            ["rsa_padding_mode:pss", "rsa_mgf1_md:sha512"],
            "KMS requires MGF1 digest = signing digest",
        ),
        (
            ["rsa_padding_mode:pss", "rsa_mgf1_md:sha1"],
            "KMS supports SHA-256, SHA-384, SHA-512 only",
        ),
    ] {
        let out = sign_with_pem(
            &dir,
            &pem,
            &d32,
            &["-pkeyopt", opts[0], "-pkeyopt", opts[1]],
        );
        assert_local_reject(&out, needle, &format!("{opts:?}"));
    }
}

/// PSS-only options are rejected when the padding is PKCS#1, not ignored.
#[test]
fn rsa_pss_options_rejected_with_pkcs1() {
    let dir = scratch("pss_pkcs1");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello");
    for opt in ["rsa_pss_saltlen:digest", "rsa_mgf1_md:sha256"] {
        let out = sign_with_pem(
            &dir,
            &pem,
            &msg,
            &[
                "-rawin",
                "-digest",
                "sha512",
                "-pkeyopt",
                "rsa_padding_mode:pkcs1",
                "-pkeyopt",
                opt,
            ],
        );
        assert_local_reject(&out, "need rsa_padding_mode:pss", opt);
    }
}

/// When KMS can't be reached, loading an ARN must fail with the provider's own
/// reason in stderr.
#[test]
fn arn_load_failure_reports_provider_reason() {
    let out = openssl(&[
        "pkey",
        "-in",
        FAKE_ARN,
        "-text",
        "-noout",
        "-provider",
        "kmssigner",
        "-provider",
        "default",
    ]);
    assert!(
        !out.status.success(),
        "ARN load with KMS unreachable must fail"
    );
    let err = stderr(&out);
    assert!(
        err.contains("KMS DescribeKey for") && err.contains("Connection refused"),
        "expected the provider's KMS error text; got: {err}"
    );
}

/// A property query is passed to the store loader, which must accept it and go
/// on to the KMS call.
#[test]
fn arn_load_with_property_query_reaches_kms() {
    let out = openssl(&[
        "pkey",
        "-in",
        FAKE_ARN,
        "-propquery",
        "?provider=kmssigner",
        "-noout",
        "-provider",
        "kmssigner",
        "-provider",
        "default",
    ]);
    assert!(
        !out.status.success(),
        "ARN load with KMS unreachable must fail"
    );
    let err = stderr(&out);
    assert!(
        err.contains("KMS DescribeKey for") && err.contains("Connection refused"),
        "expected the provider's KMS error text; got: {err}"
    );
}

/// `-propquery provider=kmssigner` pins the fetch to our provider; without it,
/// OpenSSL may satisfy genpkey from the default provider.
#[test]
fn provider_cannot_generate_keys() {
    let dir = scratch("no_keygen");
    for (name, algo_args) in [
        (
            "rsa",
            vec!["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        ),
        (
            "ec",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        ),
        ("ed25519", vec!["-algorithm", "ED25519"]),
        ("mldsa44", vec!["-algorithm", "ML-DSA-44"]),
        ("mldsa65", vec!["-algorithm", "ML-DSA-65"]),
        ("mldsa87", vec!["-algorithm", "ML-DSA-87"]),
    ] {
        let out_pem = dir.join(format!("{name}.pem"));
        let mut args = vec!["genpkey"];
        args.extend_from_slice(&algo_args);
        args.extend_from_slice(&[
            "-provider",
            "kmssigner",
            "-propquery",
            "provider=kmssigner",
            "-out",
            out_pem.to_str().expect("non-UTF-8 temp path"),
        ]);
        let out = openssl(&args);
        // The failure must be the refusal, not a module-load failure.
        assert!(
            !stderr(&out).contains("unable to load provider"),
            "{name}: kmssigner did not load: {}",
            stderr(&out)
        );
        assert!(
            !out.status.success(),
            "{name}: keygen through the kms provider must fail\nstdout: {}\nstderr: {}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            !out_pem.exists(),
            "{name}: keygen failure must not leave an output file"
        );
    }
}
