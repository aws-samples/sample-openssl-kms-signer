//! End-to-end tests: run the real `openssl` CLI against the built provider.
//!
//! Needs `openssl` (OPENSSL_BIN) built on the same libcrypto as the module
//! (OPENSSL_LIB_DIR); otherwise the test stops with "LIBCRYPTO MISMATCH".
//! Offline tests run with plain `cargo test`.
//!
//! Live tests (ignored by default; need AWS credentials):
//! - `KMS_TEST_ARN_<TYPE>` (RSA2048/RSA3072/RSA4096/EC_P256/EC_P384/EC_P521/
//!   SECP256K1/ED25519/MLDSA44/MLDSA65/MLDSA87): `live_all_key_types`; unset
//!   types are skipped.
//! - `KMS_TEST_KEY_ARN`: `live_arn_sign_does_not_fetch_public_key`.
//! - `KMS_TEST_KEY_PEM` (`openssl pkey -in <ARN> -out <PEM> ...`): `live_sign_and_verify_pem`.
//!
//! Run them with `cargo test --test e2e cli::live_ -- --include-ignored --nocapture`.

use crate::common::*;
use std::path::Path;

// Provider load / registration

#[test]
fn provider_loads_and_reports_params() {
    let out = openssl(&["list", "-providers", "-provider", "kmssigner"]);
    assert_ok(&out, "list -providers");
    let s = stdout(&out);
    assert!(
        s.contains("OpenSSL Provider for CLI Signing with AWS KMS"),
        "{s}"
    );
    assert!(s.contains("status: active"), "{s}");
}

#[test]
fn all_operations_registered() {
    for (listing, needle) in [
        ("-signature-algorithms", "ECDSA @ kmssigner"),
        ("-key-managers", "ML-DSA-65"),
        ("-store-loaders", "arn @ kmssigner"),
        (
            "-encoders",
            "provider=kmssigner,output=pem,structure=PrivateKeyInfo",
        ),
        ("-decoders", "provider=kmssigner,input=der,structure=KMSKEY"),
    ] {
        let out = openssl(&["list", "-provider", "kmssigner", listing]);
        assert_ok(&out, listing);
        assert!(
            stdout(&out).contains(needle),
            "{listing} missing {needle}:\n{}",
            stdout(&out)
        );
    }
}

fn advertised_settable_params(algo_marker: &str) -> Vec<String> {
    let out = openssl(&[
        "list",
        "-signature-algorithms",
        "-provider",
        "kmssigner",
        "-verbose",
    ]);
    assert_ok(&out, "list -signature-algorithms -verbose");
    let text = stdout(&out);

    let mut lines = text.lines();
    // Advance to the target algorithm's header line.
    for line in lines.by_ref() {
        if line.contains("@ kmssigner") && line.contains(algo_marker) {
            break;
        }
    }
    // Walk to this algorithm's "settable operation parameters:" header.
    let mut in_settable = false;
    let mut names = Vec::new();
    for line in lines.by_ref() {
        // A new algorithm header ends this algorithm's block.
        if line.contains("@ kmssigner") {
            break;
        }
        if line
            .trim_start()
            .starts_with("settable operation parameters:")
        {
            in_settable = true;
            continue;
        }
        if line
            .trim_start()
            .starts_with("retrievable operation parameters:")
        {
            break; // settable block is over
        }
        if in_settable {
            // Param rows look like "      mu: integer (max 4 bytes large)".
            if let Some((name, _)) = line.trim().split_once(':') {
                let name = name.trim().to_string();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names.sort();
    names
}

fn assert_settable_params(algo_marker: &str, expected: &[&str]) {
    let got = advertised_settable_params(algo_marker);
    let mut want: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(
        got, want,
        "{algo_marker}: advertised settable params differ from the expected list.\n\
         advertised: {got:?}\n expected:   {want:?}"
    );
}

#[test]
fn settable_params_rsa_match_readme() {
    assert_settable_params("RSA,", &["pad-mode", "saltlen", "mgf1-digest", "digest"]);
}

#[test]
fn settable_params_ecdsa_match_readme() {
    assert_settable_params("ECDSA @", &["digest"]);
}

#[test]
fn settable_params_ed25519_match_readme() {
    assert_settable_params("ED25519 }", &["instance"]);
}

#[test]
fn settable_params_mldsa_match_readme() {
    for marker in ["id-ml-dsa-44", "id-ml-dsa-65", "id-ml-dsa-87"] {
        assert_settable_params(marker, &["mu"]);
    }
}

// Decode / export / re-encode
//
// Checked-in fixtures (tests/fixtures/), one key per family. All of these only
// touch the public key EMBEDDED in the PEM.

/// Decode fixture `name`, export its public key, and re-encode it.
/// - `name`: which fixture to load (`tests/fixtures/<name>.pem`, public key in
///   `<name>.pub.pem`)
/// - `expect_header`: the first line `pkey -text` should print
fn assert_decodes_and_reencodes(name: &str, expect_header: &str) {
    let pem = fixture(name);

    // `-text` shows the key type header, the ARN and a public key.
    let out = pkey_on_pem(&pem, &["-text", "-noout"]);
    assert_ok(&out, &format!("{name}: pkey -text"));
    let s = stdout(&out);
    assert!(
        s.contains(expect_header),
        "{name}: expected header {expect_header:?} in:\n{s}"
    );
    assert!(s.contains(FAKE_ARN), "{name}: ARN missing in:\n{s}");
    assert!(s.contains("Public Key:"), "{name}: no public key in:\n{s}");

    // `-pubin` exports exactly the public key embedded in the PEM.
    let out = pkey_on_pem(&pem, &["-pubin"]);
    assert_ok(&out, &format!("{name}: pkey -pubin"));
    assert_eq!(
        stdout(&out),
        fixture_pub(name),
        "{name}: exported pubkey differs from the embedded one"
    );

    // `pkey -out` reproduces the fixture byte-for-byte.
    let rt = scratch(&format!("reenc_{name}")).join("rt.pem");
    let out = pkey_on_pem(&pem, &["-out", rt.to_str().expect("non-UTF-8 temp path")]);
    assert_ok(&out, &format!("{name}: re-encode"));
    assert_eq!(
        std::fs::read_to_string(&rt).expect("read rt.pem"),
        std::fs::read_to_string(&pem).expect("read fixture"),
        "{name}: re-encoded PEM differs from the fixture"
    );
}

#[test]
fn decode_export_rsa_2048() {
    assert_decodes_and_reencodes("rsa_2048", "KMS Key Reference (RSA, 2048 bit)");
}

#[test]
fn decode_export_ec_p256() {
    assert_decodes_and_reencodes("ec_p256", "KMS Key Reference (EC, 256 bit)");
}

#[test]
fn decode_export_ed25519() {
    assert_decodes_and_reencodes("ed25519", "KMS Key Reference (ED25519)");
}

#[test]
fn decode_export_mldsa_65() {
    assert_decodes_and_reencodes("mldsa_65", "KMS Key Reference (ML-DSA-65)");
}

// Passes local checks (fails at KMS Sign)
//
// Offline test: Sign API always fails, but local check should succeed.

#[test]
fn rsa_digest_sign_redundant_digest_param_keeps_mdctx() {
    let dir = scratch("redundant_digest");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello world");
    // -rawin already picks the default SHA-256; the extra -pkeyopt digest:sha256 must not break signing.
    let out = sign_with_pem(
        &dir,
        &pem,
        &msg,
        &[
            "-rawin",
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_mgf1_md:sha256",
            "-pkeyopt",
            "digest:sha256",
        ],
    );
    assert_passes_local_checks(&out, "invalid state", "redundant digest param");
}

/// ML-DSA external-mu happy path (shape only): a correctly-sized 64-byte mu
/// must PASS local validation.
#[test]
fn mldsa_mu_correct_size_passes_local_validation() {
    let dir = scratch("mu_ok");
    let pem = fixture("mldsa_65");
    let mu64 = write_input(&dir, "mu64.bin", &[0u8; 64]);
    let out = sign_with_pem(&dir, &pem, &mu64, &["-rawin", "-pkeyopt", "mu:1"]);
    assert_passes_local_checks(
        &out,
        "EXTERNAL_MU requires exactly 64-byte mu value",
        "64-byte mu",
    );
}

/// `mu:0` means external-mu mode is OFF (the provider gates on `mu_mode != 0`).
/// So a NON-64-byte input under `mu:0` must NOT trip the external-mu size
/// check - it stays on the RAW path.
#[test]
fn mldsa_mu_zero_does_not_enter_external_mu() {
    let dir = scratch("mu_zero");
    let pem = fixture("mldsa_65");
    let msg = write_input(&dir, "msg10.bin", &[0u8; 10]);
    let out = sign_with_pem(&dir, &pem, &msg, &["-rawin", "-pkeyopt", "mu:0"]);
    assert_passes_local_checks(
        &out,
        "EXTERNAL_MU requires exactly 64-byte mu value",
        "mu:0 (external-mu off)",
    );
}

/// The CLI delivers `rsa_pss_saltlen` as a STRING, and
/// every value that resolves to salt length = digest length must be accepted.
#[test]
fn rsa_pss_saltlen_digest_length_values_accepted() {
    let dir = scratch("pss_salt_ok");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello");
    for (digest, saltlen) in [
        ("sha256", "32"),
        ("sha384", "48"),
        ("sha512", "64"),
        ("sha256", "-1"),
        ("sha256", "-4"),
        ("sha256", "digest"),
        ("sha256", "auto-digestmax"),
    ] {
        let salt_opt = format!("rsa_pss_saltlen:{saltlen}");
        let out = sign_with_pem(
            &dir,
            &pem,
            &msg,
            &[
                "-rawin",
                "-digest",
                digest,
                "-pkeyopt",
                "rsa_padding_mode:pss",
                "-pkeyopt",
                &salt_opt,
            ],
        );
        assert_passes_local_checks(&out, "salt length", &format!("{digest} saltlen {saltlen}"));
    }
}

/// `-rawin` starts with a default SHA-256 digest, so a salt length given before
/// `digest:sha384` must not be compared with SHA-256: only the final digest counts.
#[test]
fn rsa_pss_saltlen_before_digest_accepted() {
    let dir = scratch("pss_salt_first");
    let pem = fixture("rsa_2048");
    let msg = write_input(&dir, "msg.txt", b"hello");
    let out = sign_with_pem(
        &dir,
        &pem,
        &msg,
        &[
            "-rawin",
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_pss_saltlen:48",
            "-pkeyopt",
            "digest:sha384",
        ],
    );
    assert_passes_local_checks(&out, "salt length", "saltlen 48 before digest:sha384");
}

/// A later `rsa_pss_saltlen:digest` replaces an earlier explicit length, so
/// the earlier value is not checked against the digest set afterwards.
#[test]
fn rsa_pss_saltlen_digest_replaces_earlier_length() {
    let dir = scratch("pss_salt_reset");
    let pem = fixture("rsa_2048");
    let d48 = write_input(&dir, "d48.bin", &[0u8; 48]);
    let out = sign_with_pem(
        &dir,
        &pem,
        &d48,
        &[
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_pss_saltlen:32",
            "-pkeyopt",
            "rsa_pss_saltlen:digest",
            "-pkeyopt",
            "digest:sha384",
        ],
    );
    assert_passes_local_checks(&out, "salt length", "saltlen 32 then digest, digest sha384");
}

/// Sign a raw message larger than 4KB with an ML-DSA KMS KEY PEM (public key local).
/// - 4.x has `ML-DSA-MU`. The provider encodes the message into a 64-byte mu itself and signs
///   with EXTERNAL_MU (PASSED)
/// - 3.x has no `ML-DSA-MU`. It falls back to RAW message type (FAILED).
#[test]
fn mldsa_over_raw_limit_depends_on_openssl_version() {
    let dir = scratch("mldsa_big");
    let pem = fixture("mldsa_65");
    let big = write_input(&dir, "big.bin", &[0x5au8; 5000]);
    let out = sign_with_pem_logged(&dir, &pem, &big, &["-rawin"]);
    if openssl_major_version() >= 4 {
        assert!(
            stderr(&out).contains("provider-computed mu from 5000-byte message"),
            "4.x: expected the provider-computed mu path; got: {}",
            stderr(&out)
        );
        assert_passes_local_checks(&out, "KMS RAW limit is 4096", "5000-byte ML-DSA (4.x)");
    } else {
        assert_local_reject(&out, "KMS RAW limit is 4096", "5000-byte ML-DSA (3.x)");
    }
}

// Live (opt-in)
//
// Set KMS_TEST_KEY_PEM to a real KMS KEY PEM (with AWS creds + region) to
// exercise Sign end-to-end. `#[ignore]`d: run with --include-ignored.

#[test]
#[ignore = "live KMS: set KMS_TEST_* and run with --include-ignored"]
fn live_sign_and_verify_pem() {
    let pem = require_live_var("KMS_TEST_KEY_PEM");
    let dir = scratch("live");

    // Pick the digest KMS requires for this key (for EC it's fixed per curve).
    // Ed25519/ML-DSA sign the raw message, so they take the -rawin branch.
    let digest = live_dgst_flag(&pem);

    let msg = dir.join("msg.txt");
    std::fs::write(&msg, b"live e2e test message").unwrap();
    let sig = dir.join("sig.bin");
    let pub_pem = dir.join("pub.pem");

    // Export the public key once for verification.
    assert_ok(
        &openssl_live(&[
            "pkey",
            "-pubin",
            "-in",
            &pem,
            "-provider",
            "default",
            "-provider",
            "kmssigner",
            "-out",
            pub_pem.to_str().expect("non-UTF-8 temp path"),
        ]),
        "pub export",
    );

    match digest {
        // Hash-then-sign families (RSA, ECDSA): dgst with the paired digest.
        Some(dflag) => {
            assert_ok(
                &openssl_live(&[
                    "dgst",
                    dflag,
                    "-sign",
                    &pem,
                    "-provider",
                    "default",
                    "-provider",
                    "kmssigner",
                    "-out",
                    sig.to_str().expect("non-UTF-8 temp path"),
                    msg.to_str().expect("non-UTF-8 temp path"),
                ]),
                "live sign",
            );
            let out = openssl_live(&[
                "dgst",
                dflag,
                "-verify",
                pub_pem.to_str().expect("non-UTF-8 temp path"),
                "-signature",
                sig.to_str().expect("non-UTF-8 temp path"),
                msg.to_str().expect("non-UTF-8 temp path"),
            ]);
            assert_ok(&out, "verify");
            assert!(stdout(&out).contains("Verified OK"), "{}", stdout(&out));
        }
        // Raw-message families (Ed25519, ML-DSA): pkeyutl -rawin, no digest.
        None => {
            assert_ok(
                &sign_with_pem_live(&dir, Path::new(&pem), &msg, &["-rawin"]),
                "live raw sign",
            );
            let out = openssl_live(&[
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                pub_pem.to_str().expect("non-UTF-8 temp path"),
                "-in",
                msg.to_str().expect("non-UTF-8 temp path"),
                "-sigfile",
                dir.join("sig").to_str().expect("non-UTF-8 temp path"),
                "-provider",
                "default",
            ]);
            assert_ok(&out, "raw verify");
        }
    }
}

/// Choose the `dgst` digest flag KMS pairs with the key in `pem`, by reading
/// the provider's `-text` header ("KMS Key Reference (<TYPE>, <bits>
/// bit)"). Returns `Some("-shaNNN")` for the hash-then-sign families (RSA,
/// ECDSA) or `None` for the raw-message families (Ed25519, ML-DSA).
fn live_dgst_flag(pem: &str) -> Option<&'static str> {
    let out = openssl_live(&[
        "pkey",
        "-in",
        pem,
        "-provider",
        "kmssigner",
        "-provider",
        "default",
        "-text",
        "-noout",
    ]);
    assert_ok(&out, "live: read key header");
    let header = stdout(&out);
    // First line: "KMS Key Reference (<TYPE>, <bits> bit)".
    let first = header.lines().next().unwrap_or("");
    if first.contains("RSA") {
        Some("-sha256")
    } else if first.contains("(EC,") {
        // ECDSA digest is curve-locked by bit size.
        if first.contains("521 bit") {
            Some("-sha512")
        } else if first.contains("384 bit") {
            Some("-sha384")
        } else {
            Some("-sha256") // P-256 and secp256k1
        }
    } else {
        // ED25519 / ML-DSA: raw-message signing, no external digest.
        None
    }
}

/// Signing directly with an ARN: must NOT trigger a `kms:GetPublicKey`.
#[test]
#[ignore = "live KMS: set KMS_TEST_* and run with --include-ignored"]
fn live_arn_sign_does_not_fetch_public_key() {
    let arn = require_live_var("KMS_TEST_KEY_ARN");
    let dir = scratch("live_arn_no_getpub");
    let msg = dir.join("msg.txt");
    std::fs::write(&msg, b"arn sign regression").unwrap();
    let sig = dir.join("sig.bin");

    let dflag = live_dgst_flag(&arn);
    let out = match dflag {
        // Hash-then-sign families (RSA, ECDSA): dgst with the paired digest.
        Some(dflag) => openssl_live_logged(&[
            "dgst",
            dflag,
            "-sign",
            &arn,
            "-provider",
            "default",
            "-provider",
            "kmssigner",
            "-out",
            sig.to_str().expect("non-UTF-8 temp path"),
            msg.to_str().expect("non-UTF-8 temp path"),
        ]),
        // Raw-message families (Ed25519, ML-DSA): pkeyutl -rawin, no digest.
        None => openssl_live_logged(&[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            &arn,
            "-in",
            msg.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "default",
            "-provider",
            "kmssigner",
            "-out",
            sig.to_str().expect("non-UTF-8 temp path"),
        ]),
    };
    assert_ok(&out, "live arn sign");
    let log = stderr(&out);

    // With `default` first, OpenSSL tries to copy the key into the default
    // provider and calls our keymgmt export; it must give only the ARN.
    assert!(
        log.contains("Exporting KMS key reference (ARN only)"),
        "expected the ARN-only export path; provider log:\n{log}"
    );
    // must NOT fetch the public key on the signing path
    assert!(
        !log.contains("calling GetPublicKey"),
        "ARN sign must not trigger GetPublicKey; provider log:\n{log}"
    );
    // must have actually produced a signature.
    assert!(
        log.contains("signature ready"),
        "expected a signature to be produced; provider log:\n{log}"
    );
}

// Multi-key-type live matrix (opt-in, real KMS)

/// Signing family for the live matrix
#[derive(Clone, Copy, Debug, PartialEq)]
enum LiveFamily {
    Rsa,
    Ec,
    Ed25519,
    MlDsa,
}

/// Read the key family + ECDSA digest flag from an ARN (or PEM), using the
/// provider's own `-text` header - the same signal `live_dgst_flag` uses.
fn live_family(reference: &str) -> LiveFamily {
    let out = openssl_live(&[
        "pkey",
        "-in",
        reference,
        "-provider",
        "kmssigner",
        "-provider",
        "default",
        "-text",
        "-noout",
    ]);
    assert_ok(&out, "live matrix: read key header");
    let first = stdout(&out).lines().next().unwrap_or("").to_string();
    if first.contains("RSA") {
        LiveFamily::Rsa
    } else if first.contains("(EC,") {
        LiveFamily::Ec
    } else if first.contains("ML-DSA") || first.contains("ML_DSA") {
        LiveFamily::MlDsa
    } else if first.contains("ED25519") {
        LiveFamily::Ed25519
    } else {
        panic!("live matrix: unrecognised key header {first:?}")
    }
}

/// Whether the provider can resolve this ARN at all (DescribeKey succeeds).
/// A configured key that is not reachable fails the live matrix.
fn live_reachable(arn: &str) -> bool {
    openssl_live(&[
        "pkey",
        "-in",
        arn,
        "-provider",
        "kmssigner",
        "-provider",
        "default",
        "-text",
        "-noout",
    ])
    .status
    .success()
}

/// Run the full CLI operation matrix for one live KMS key: mint a PEM, export
/// the public key, sign+verify per family (RSA PKCS1+PSS, ECDSA curve-locked,
/// Ed25519/ML-DSA raw, ML-DSA external-mu), then CSR + self-signed cert +
/// cert-from-CSR + chain verify.
fn run_live_matrix(name: &str, arn: &str) {
    let dir = scratch(&format!("live_matrix_{name}"));
    let pem = dir.join("key.pem");
    let pubp = dir.join("pub.pem");
    let sig = dir.join("sig.bin");
    let msg = dir.join("msg.txt");
    std::fs::write(&msg, b"live matrix message").unwrap();

    // Mint the KMS KEY PEM + export public key.
    assert_ok(
        &openssl_live(&[
            "pkey",
            "-in",
            arn,
            "-out",
            pem.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
        ]),
        &format!("{name}: mint PEM"),
    );
    let pem_s = pem.to_str().expect("non-UTF-8 temp path");
    assert_ok(
        &openssl_live(&[
            "pkey",
            "-in",
            pem_s,
            "-pubout",
            "-out",
            pubp.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
            "-provider",
            "default",
        ]),
        &format!("{name}: export public key"),
    );
    assert_ok(
        &openssl_live(&[
            "pkey",
            "-in",
            pem_s,
            "-text",
            "-noout",
            "-provider",
            "kmssigner",
            "-provider",
            "default",
        ]),
        &format!("{name}: print key"),
    );

    let family = live_family(arn);
    let pub_s = pubp.to_str().expect("non-UTF-8 temp path");
    let sig_s = sig.to_str().expect("non-UTF-8 temp path");
    let msg_s = msg.to_str().expect("non-UTF-8 temp path");

    match family {
        LiveFamily::Rsa => {
            // PKCS#1 v1.5
            assert_ok(
                &openssl_live(&[
                    "dgst",
                    "-sha256",
                    "-sign",
                    pem_s,
                    "-out",
                    sig_s,
                    "-provider",
                    "kmssigner",
                    "-provider",
                    "default",
                    msg_s,
                ]),
                &format!("{name}: PKCS1 sign"),
            );
            let v = openssl_live(&[
                "dgst",
                "-sha256",
                "-verify",
                pub_s,
                "-signature",
                sig_s,
                msg_s,
            ]);
            assert_ok(&v, &format!("{name}: PKCS1 verify"));
            assert!(
                stdout(&v).contains("Verified OK"),
                "{name}: PKCS1 verify output: {}",
                stdout(&v)
            );
            // RSA-PSS
            assert_ok(
                &openssl_live(&[
                    "dgst",
                    "-sha512",
                    "-sign",
                    pem_s,
                    "-sigopt",
                    "rsa_padding_mode:pss",
                    "-sigopt",
                    "rsa_pss_saltlen:digest",
                    "-sigopt",
                    "rsa_mgf1_md:sha512",
                    "-provider",
                    "kmssigner",
                    "-provider",
                    "default",
                    "-out",
                    sig_s,
                    msg_s,
                ]),
                &format!("{name}: PSS sign"),
            );
            let v = openssl_live(&[
                "dgst",
                "-sha512",
                "-verify",
                pub_s,
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-sigopt",
                "rsa_mgf1_md:sha512",
                "-signature",
                sig_s,
                msg_s,
            ]);
            assert_ok(&v, &format!("{name}: PSS verify"));
            assert!(
                stdout(&v).contains("Verified OK"),
                "{name}: PSS verify output: {}",
                stdout(&v)
            );
        }
        LiveFamily::Ec => {
            let dflag = live_dgst_flag(arn).expect("EC key must pair a digest");
            assert_ok(
                &openssl_live(&[
                    "dgst",
                    dflag,
                    "-sign",
                    pem_s,
                    "-out",
                    sig_s,
                    "-provider",
                    "kmssigner",
                    "-provider",
                    "default",
                    msg_s,
                ]),
                &format!("{name}: ECDSA sign"),
            );
            let v = openssl_live(&["dgst", dflag, "-verify", pub_s, "-signature", sig_s, msg_s]);
            assert_ok(&v, &format!("{name}: ECDSA verify"));
            assert!(
                stdout(&v).contains("Verified OK"),
                "{name}: ECDSA verify output: {}",
                stdout(&v)
            );
        }
        LiveFamily::Ed25519 | LiveFamily::MlDsa => {
            // Raw-message sign (<=4KB) via pkeyutl -rawin.
            assert_ok(
                &sign_with_pem_live(&dir, &pem, &msg, &["-rawin"]),
                &format!("{name}: raw sign"),
            );
            assert_ok(
                &openssl_live(&[
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-inkey",
                    pub_s,
                    "-in",
                    msg_s,
                    "-sigfile",
                    dir.join("sig").to_str().expect("non-UTF-8 temp path"),
                    "-provider",
                    "default",
                ]),
                &format!("{name}: raw verify"),
            );
            // ML-DSA also supports external-mu (no size cap): compute mu, sign it.
            if family == LiveFamily::MlDsa {
                let pub_der = dir.join("pub.der");
                let big = dir.join("big.bin");
                std::fs::write(&big, vec![0x5au8; 8192]).unwrap();
                assert_ok(
                    &openssl_live(&[
                        "pkey",
                        "-pubin",
                        "-in",
                        pub_s,
                        "-inform",
                        "PEM",
                        "-outform",
                        "DER",
                        "-provider",
                        "default",
                        "-out",
                        pub_der.to_str().expect("non-UTF-8 temp path"),
                    ]),
                    &format!("{name}: public DER for mu"),
                );
                // FIPS 204: tr = SHAKE256(pk, 64) over the RAW encoded public
                // key (not the SPKI wrapper); mu = SHAKE256(tr || 0x00 || 0x00 || msg, 64).
                let spki = std::fs::read(&pub_der).unwrap();
                let raw_pk = kmssigner::asn1::spki_encoded_public_key(&spki).unwrap_or_else(|| {
                    panic!("{name}: could not extract raw ML-DSA key from SPKI")
                });
                let raw_pk_path = write_input(&dir, "raw_pk.bin", &raw_pk);
                let tr = openssl_live(&[
                    "dgst",
                    "-shake256",
                    "-xoflen",
                    "64",
                    "-binary",
                    raw_pk_path.to_str().expect("non-UTF-8 temp path"),
                ]);
                assert_ok(&tr, &format!("{name}: mu tr"));
                let mut mu_input = tr.stdout.clone();
                mu_input.extend_from_slice(&[0x00, 0x00]);
                mu_input.extend_from_slice(&std::fs::read(&big).unwrap());
                let mu_in_path = dir.join("mu_input.bin");
                std::fs::write(&mu_in_path, &mu_input).unwrap();
                let mu = openssl_live(&[
                    "dgst",
                    "-shake256",
                    "-xoflen",
                    "64",
                    "-binary",
                    mu_in_path.to_str().expect("non-UTF-8 temp path"),
                ]);
                assert_ok(&mu, &format!("{name}: mu compute"));
                let mu_path = dir.join("mu.bin");
                std::fs::write(&mu_path, &mu.stdout).unwrap();
                assert_ok(
                    &openssl_live(&[
                        "pkeyutl",
                        "-sign",
                        "-inkey",
                        pem_s,
                        "-in",
                        mu_path.to_str().expect("non-UTF-8 temp path"),
                        "-pkeyopt",
                        "mu:1",
                        "-out",
                        sig_s,
                        "-provider",
                        "kmssigner",
                        "-provider",
                        "default",
                    ]),
                    &format!("{name}: external-mu sign (large msg)"),
                );
                assert_ok(
                    &openssl_live(&[
                        "pkeyutl",
                        "-verify",
                        "-pkeyopt",
                        "mu:1",
                        "-pubin",
                        "-inkey",
                        pub_s,
                        "-in",
                        mu_path.to_str().expect("non-UTF-8 temp path"),
                        "-sigfile",
                        sig_s,
                        "-provider",
                        "default",
                    ]),
                    &format!("{name}: external-mu verify"),
                );
                // The real proof: the external-mu signature must verify as a
                // pure ML-DSA signature over the 8 KiB MESSAGE (default
                // provider only). The mu:1 verify above re-checks the same mu.
                assert_ok(
                    &openssl_live(&[
                        "pkeyutl",
                        "-verify",
                        "-rawin",
                        "-pubin",
                        "-inkey",
                        pub_s,
                        "-in",
                        big.to_str().expect("non-UTF-8 temp path"),
                        "-sigfile",
                        sig_s,
                        "-provider",
                        "default",
                    ]),
                    &format!("{name}: external-mu signature verifies over the message"),
                );
            }
        }
    }

    // Certificate operations (all families).
    let csr = dir.join("csr.pem");
    let root = dir.join("root.crt");
    let leaf = dir.join("leaf.crt");
    assert_ok(
        &openssl_live(&[
            "req",
            "-new",
            "-key",
            pem_s,
            "-subj",
            &format!("/CN=live-matrix {name}"),
            "-out",
            csr.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
            "-provider",
            "default",
        ]),
        &format!("{name}: CSR"),
    );
    // `req -verify` prints "...self-signature verify OK" to stderr.
    let v = openssl_live(&[
        "req",
        "-in",
        csr.to_str().expect("non-UTF-8 temp path"),
        "-verify",
        "-noout",
        "-provider",
        "kmssigner",
        "-provider",
        "default",
    ]);
    assert_ok(&v, &format!("{name}: CSR verify"));
    assert!(
        stderr(&v).contains("verify OK") || stdout(&v).contains("verify OK"),
        "{name}: CSR self-signature not verified: {}",
        stderr(&v)
    );
    assert_ok(
        &openssl_live(&[
            "req",
            "-x509",
            "-new",
            "-key",
            pem_s,
            "-subj",
            &format!("/CN=live-matrix {name} CA"),
            "-days",
            "1",
            "-out",
            root.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
            "-provider",
            "default",
        ]),
        &format!("{name}: self-signed cert"),
    );
    // Verify the self-signed certificate's own signature, as in the README
    // (default provider only; -check_ss_sig, since a trust anchor's
    // self-signature is otherwise not checked).
    let root_s = root.to_str().expect("non-UTF-8 temp path");
    let v = openssl_live(&[
        "verify",
        "-check_ss_sig",
        "-provider",
        "default",
        "-CAfile",
        root_s,
        root_s,
    ]);
    assert_ok(&v, &format!("{name}: self-signed cert verify"));
    assert!(
        stdout(&v).contains("OK"),
        "{name}: self-signed cert not verified: {}",
        stdout(&v)
    );
    assert_ok(
        &openssl_live(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().expect("non-UTF-8 temp path"),
            "-CA",
            root.to_str().expect("non-UTF-8 temp path"),
            "-CAkey",
            pem_s,
            "-days",
            "1",
            "-out",
            leaf.to_str().expect("non-UTF-8 temp path"),
            "-provider",
            "kmssigner",
            "-provider",
            "default",
        ]),
        &format!("{name}: cert from CSR"),
    );
    let v = openssl_live(&[
        "verify",
        "-CAfile",
        root.to_str().expect("non-UTF-8 temp path"),
        leaf.to_str().expect("non-UTF-8 temp path"),
    ]);
    assert_ok(&v, &format!("{name}: leaf verify"));
    assert!(
        stdout(&v).contains("OK"),
        "{name}: leaf not verified: {}",
        stdout(&v)
    );
}

/// Full live matrix across every supported key type - opt-in, real KMS.
///
/// Each key type is configured by its own env var. Empty/unset => that key
/// type is excluded, so a subset of keys is fine; but a configured key that
/// is NOT reachable fails the test (e.g. expired credentials):
///   KMS_TEST_ARN_RSA2048, KMS_TEST_ARN_RSA4096,
///   KMS_TEST_ARN_EC_P256, KMS_TEST_ARN_EC_P521, KMS_TEST_ARN_SECP256K1,
///   KMS_TEST_ARN_ED25519, KMS_TEST_ARN_MLDSA44, KMS_TEST_ARN_MLDSA87
///
/// For each, it runs mint/pubout/sign+verify (family-appropriate) plus CSR,
/// self-signed cert, cert-from-CSR, and chain verification. If no key vars are
/// set at all, the test fails when run.
#[test]
#[ignore = "live KMS: set KMS_TEST_* and run with --include-ignored"]
fn live_all_key_types() {
    let keys: [(&str, &str); 11] = [
        ("rsa2048", "KMS_TEST_ARN_RSA2048"),
        ("rsa3072", "KMS_TEST_ARN_RSA3072"),
        ("rsa4096", "KMS_TEST_ARN_RSA4096"),
        ("ecp256", "KMS_TEST_ARN_EC_P256"),
        ("ecp384", "KMS_TEST_ARN_EC_P384"),
        ("ecp521", "KMS_TEST_ARN_EC_P521"),
        ("secp256k1", "KMS_TEST_ARN_SECP256K1"),
        ("ed25519", "KMS_TEST_ARN_ED25519"),
        ("mldsa44", "KMS_TEST_ARN_MLDSA44"),
        ("mldsa65", "KMS_TEST_ARN_MLDSA65"),
        ("mldsa87", "KMS_TEST_ARN_MLDSA87"),
    ];

    let mut ran = 0usize;
    let mut configured = 0usize;
    let mut unreachable: Vec<&str> = Vec::new();
    for (name, var) in keys {
        let Ok(arn) = std::env::var(var) else {
            continue;
        };
        if arn.is_empty() {
            continue;
        }
        configured += 1;
        if !live_reachable(&arn) {
            // A configured key that can't be reached fails the test.
            eprintln!("live matrix: {name} - {var} set but NOT reachable");
            unreachable.push(name);
            continue;
        }
        eprintln!("live matrix: running {name}");
        run_live_matrix(name, &arn);
        ran += 1;
    }

    assert!(
        configured > 0,
        "live test requested but no KMS_TEST_ARN_* key is set (see the tests/e2e/cli.rs header)"
    );
    eprintln!("live matrix: ran {ran}/{configured} configured key type(s)");
    assert!(
        unreachable.is_empty(),
        "live matrix: configured key type(s) not reachable: {}",
        unreachable.join(", ")
    );
}
