//! Shared E2E test harness: locate/stage the provider module, run `openssl`,
//! load the checked-in `KMS KEY` PEM fixtures, and assert local-reject /
//! reached-KMS outcomes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::time::SystemTime;

pub const FAKE_ARN: &str =
    "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

pub fn require_live_var(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("live test requested but {name} is not set (see the tests/e2e/cli.rs header)"),
    }
}

pub fn openssl_bin() -> String {
    std::env::var("OPENSSL_BIN").unwrap_or_else(|_| "openssl".to_string())
}

fn print_env_banner_once() {
    static CHECKED: OnceLock<()> = OnceLock::new();
    CHECKED.get_or_init(|| {
        let bin = openssl_bin();
        let version = Command::new(&bin)
            .arg("version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|_| "<could not run>".to_string());
        eprintln!(
            "[tests/e2e] openssl bin: {bin} ({version})\n\
             [tests/e2e] module dir:  {}",
            module_dir().display()
        );
        check_libcrypto_consistency(&bin);
    });
}

/// Fail fast if `openssl` and the staged module use different libcrypto installs.
fn check_libcrypto_consistency(bin: &str) {
    let Some(module_libcrypto) = module_linked_libcrypto() else {
        return; // couldn't determine it - don't block the run on that.
    };

    let Ok(out) = Command::new(bin).arg("version").arg("-m").output() else {
        return; // openssl can't start; the test's own spawn fails right after.
    };
    let modules_line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // `MODULESDIR: "<prefix>/lib/ossl-modules"` -> `<prefix>/lib`.
    let Some(modules_dir) = modules_line
        .split_once("MODULESDIR:")
        .map(|(_, v)| v.trim().trim_matches('"'))
    else {
        return; // unexpected format - don't block the run on a parse miss.
    };
    let Some(cli_lib_dir) = std::path::Path::new(modules_dir).parent() else {
        return;
    };

    // Compare canonical directories, not file paths: file names can differ
    // (libcrypto.4.dylib vs libcrypto.dylib) and paths can be symlinks.
    let canon = |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let module_lib_dir = module_libcrypto.parent().unwrap_or(&module_libcrypto);
    let built_path = module_lib_dir;
    if canon(built_path) != canon(cli_lib_dir) {
        panic!(
            "\n\
             +==============================================================+\n\
             | LIBCRYPTO MISMATCH - refusing to run E2E tests                |\n\
             +==============================================================+\n\
             The staged provider module is linked against:\n    {}\n\
             but `{bin}` resolves its libcrypto from:\n    {}\n\
             \n\
             These must be the SAME install. Loading two different libcrypto\n\
             instances in one process is what produces confusing errors like\n\
             \"Public Key operation error\" / \"Error initializing context\" /\n\
             \"Can't set parameter\" instead of the provider's own messages.\n\
             \n\
             Fix: set OPENSSL_LIB_DIR to match OPENSSL_BIN's install and force\n\
             a clean rebuild (cargo clean -p kms-signer\n\
             - `cargo test` alone does not always relink on its own, even with\n\
             OPENSSL_LIB_DIR set: if only test code needed recompiling, the lib\n\
             itself is not relinked):\n\
             \n    cargo clean -p kms-signer\n\
             \n    OPENSSL_LIB_DIR=<bin's lib dir> OPENSSL_BIN={bin} cargo test\n",
            module_libcrypto.display(),
            cli_lib_dir.display()
        );
    }
}

/// Read the libcrypto path the staged module is dynamically linked against,
/// straight from the module file (`otool -L` on macOS, `ldd` on Linux) - the
/// ground truth `check_libcrypto_consistency` relies on. `None` on any other
/// platform or on any parse/exec failure (never blocks the test run).
fn module_linked_libcrypto() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let dst_name = "kmssigner.dylib";
    #[cfg(target_os = "linux")]
    let dst_name = "kmssigner.so";
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return None;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let module_path = module_dir().join(dst_name);

        #[cfg(target_os = "macos")]
        let out = Command::new("otool").arg("-L").arg(&module_path).output();
        #[cfg(target_os = "linux")]
        let out = Command::new("ldd").arg(&module_path).output();

        let out = out.ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let line = line.trim();
            #[cfg(target_os = "macos")]
            {
                // "	/path/to/libcrypto.N.dylib (compatibility version ...)"
                if line.contains("libcrypto") {
                    let path = line.split_whitespace().next()?;
                    return Some(PathBuf::from(path));
                }
            }
            #[cfg(target_os = "linux")]
            {
                // "	libcrypto.so.N => /path/to/libcrypto.so.N (0x...)"
                if line.contains("libcrypto")
                    && let Some((_, rhs)) = line.split_once("=>")
                {
                    let path = rhs.split_whitespace().next()?;
                    return Some(PathBuf::from(path));
                }
            }
        }
        None
    }
}

/// Directory containing the staged provider module (kmssigner.dylib / kmssigner.so),
/// created once per test process (`kms-provider-e2e-modules/<pid>/`) from the
/// cdylib `cargo build` placed in target/{profile}/.
pub fn module_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        // CARGO_TARGET_TMPDIR is <target-dir>/tmp (set by Cargo for integration
        // tests). Only target/{profile}/ is a stable output location; the layout
        // below it (deps/, build/) is internal to Cargo and changed in 1.100.
        let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .expect("target dir");
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let profile_dir = target_dir.join(profile);

        #[cfg(target_os = "macos")]
        let (src_name, dst_name) = ("libkmssigner.dylib", "kmssigner.dylib");
        #[cfg(not(target_os = "macos"))]
        let (src_name, dst_name) = ("libkmssigner.so", "kmssigner.so");

        let src = profile_dir.join(src_name);
        assert!(
            src.exists(),
            "provider cdylib not found at {src:?} - run `cargo build`"
        );

        // `cargo test` does not refresh target/{profile}/ (only `cargo build`
        // does), so refuse a module older than the sources.
        let built = src
            .metadata()
            .and_then(|m| m.modified())
            .expect("module mtime");
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let newer = newer_file(&manifest_dir.join("src"), built)
            .or_else(|| newer_file(&manifest_dir.join("build.rs"), built));
        if let Some(path) = newer {
            panic!("{src:?} is older than {path:?} - run `cargo build`");
        }

        // Copy into a per-process dir via a temp file + rename, so concurrent runs
        // never load a half-written or overwritten module. Dirs older than 6 h are removed.
        let root = profile_dir.join("kms-provider-e2e-modules");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(6 * 3600));
                if stale {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let dir = root.join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).expect("create module dir");
        let tmp = dir.join(format!("{dst_name}.tmp"));
        std::fs::copy(&src, &tmp).expect("stage module");
        std::fs::rename(&tmp, dir.join(dst_name)).expect("atomic stage");
        dir
    })
}

/// First file at or under `path` modified after `than`.
fn newer_file(path: &Path, than: SystemTime) -> Option<PathBuf> {
    if path.is_dir() {
        std::fs::read_dir(path)
            .ok()?
            .flatten()
            .find_map(|e| newer_file(&e.path(), than))
    } else {
        let modified = path.metadata().and_then(|m| m.modified()).ok()?;
        (modified > than).then(|| path.to_path_buf())
    }
}

/// Per-test temp dir, `kms_prov_e2e_<pid>_<name>`. Kept after the test (handy
/// when it fails); other runs' dirs older than 6 h are removed once per process.
pub fn scratch(name: &str) -> PathBuf {
    static SWEEP: OnceLock<()> = OnceLock::new();
    SWEEP.get_or_init(|| {
        let prefix = "kms_prov_e2e_";
        let mine = format!("{prefix}{}_", std::process::id());
        if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let fname = fname.to_string_lossy();
                // Skip fresh dirs: another run may still be using them.
                let stale = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(6 * 3600));
                if fname.starts_with(prefix) && !fname.starts_with(&mine) && stale {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
    });
    let dir = std::env::temp_dir().join(format!("kms_prov_e2e_{}_{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Upper bound on one spawned `openssl` run (default 180 s; override with
/// `KMS_TEST_CMD_TIMEOUT_SECS`).
fn cmd_timeout() -> std::time::Duration {
    let secs = std::env::var("KMS_TEST_CMD_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(180);
    std::time::Duration::from_secs(secs)
}

pub fn run_with_timeout(cmd: &mut Command) -> Output {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl");
    let drain = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
            buf
        })
    };
    let out_t = drain(Box::new(child.stdout.take().expect("stdout piped")));
    let err_t = drain(Box::new(child.stderr.take().expect("stderr piped")));
    let deadline = std::time::Instant::now() + cmd_timeout();
    let status = loop {
        if let Some(st) = child.try_wait().expect("wait openssl") {
            break st;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "openssl did not finish within {:?} (KMS_TEST_CMD_TIMEOUT_SECS): {cmd:?}",
                cmd_timeout()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    Output {
        status,
        stdout: out_t.join().expect("stdout reader"),
        stderr: err_t.join().expect("stderr reader"),
    }
}

pub fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}
pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

pub fn assert_ok(o: &Output, what: &str) {
    assert!(
        o.status.success(),
        "{what} failed\nstdout: {}\nstderr: {}",
        stdout(o),
        stderr(o)
    );
}

/// Checked-in `KMS KEY` PEM fixture `tests/fixtures/<name>.pem`: one public
/// key per key family with [`FAKE_ARN`].
/// Read-only: tests write output to [`scratch`].
pub fn fixture(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{name}.pem"));
    assert!(p.exists(), "missing fixture {p:?}");
    p
}

/// The public key embedded in fixture `<key>`, as PEM
/// (`tests/fixtures/<key>.pub.pem`), for comparison with `pkey -pubin`.
pub fn fixture_pub(key: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{key}.pub.pem"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p:?}: {e}"))
}

/// The SubjectPublicKeyInfo DER of fixture `<key>`, for tests that wrap a
/// real public key in a deliberately bad `KMS KEY` body.
pub fn fixture_spki_der(key: &str) -> Vec<u8> {
    let pem = fixture_pub(key);
    let dir = scratch(&format!("spki_{key}"));
    let pub_pem = write_input(&dir, "pub.pem", pem.as_bytes());
    let out = openssl(&[
        "pkey",
        "-pubin",
        "-in",
        pub_pem.to_str().expect("non-UTF-8 temp path"),
        "-outform",
        "DER",
    ]);
    assert_ok(&out, "pubkey to DER");
    out.stdout
}

/// Wrap an arbitrary body in KMS KEY PEM armor (base64).
pub fn write_kms_pem(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
    let body_path = dir.join(format!("{name}_body.bin"));
    std::fs::write(&body_path, body).expect("write body");
    let b64 = openssl(&[
        "base64",
        "-in",
        body_path.to_str().expect("non-UTF-8 temp path"),
    ]);
    assert_ok(&b64, "base64");
    let pem = dir.join(format!("{name}.pem"));
    std::fs::write(
        &pem,
        format!(
            "-----BEGIN KMS KEY-----\n{}-----END KMS KEY-----\n",
            stdout(&b64)
        ),
    )
    .expect("write KMS KEY PEM");
    pem
}

/// `openssl pkey -in <pem> -provider kmssigner -provider default <extra...>`,
/// offline. The canonical "load a KMS KEY PEM" invocation used by the
/// decode/export tests (a synthetic PEM needs no KMS call).
pub fn pkey_on_pem(pem: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["pkey", "-in", pem.to_str().expect("non-UTF-8 temp path")];
    args.extend_from_slice(&["-provider", "kmssigner", "-provider", "default"]);
    args.extend_from_slice(extra);
    openssl(&args)
}

/// AWS settings for offline tests: dummy keys (the SDK uses them first, so no
/// real credentials are read) and a closed local KMS endpoint, so any KMS call
/// fails at once without leaving the machine.
pub const OFFLINE_AWS_ENV: &[(&str, &str)] = &[
    ("AWS_ACCESS_KEY_ID", "test"),
    ("AWS_SECRET_ACCESS_KEY", "test"),
    ("AWS_REGION", "us-east-1"),
    ("AWS_ENDPOINT_URL_KMS", "http://127.0.0.1:1"),
    ("AWS_MAX_ATTEMPTS", "1"),
];

/// Spawn `openssl <args>` against the staged module. Offline runs apply
/// [`OFFLINE_AWS_ENV`]; `extra` is applied last either way.
fn run_openssl(args: &[&str], offline: bool, extra: &[(&str, &str)]) -> Output {
    print_env_banner_once();
    let mut cmd = Command::new(openssl_bin());
    cmd.args(args).env("OPENSSL_MODULES", module_dir());
    if offline {
        for (k, v) in OFFLINE_AWS_ENV {
            cmd.env(k, v);
        }
    }
    for (k, v) in extra {
        cmd.env(k, v);
    }
    run_with_timeout(&mut cmd)
}

/// Run `openssl <args>` with the offline AWS environment: the default for every
/// non-live test, so no KMS call can reach a real account.
pub fn openssl(args: &[&str]) -> Output {
    run_openssl(args, true, &[])
}

/// [`openssl`] (offline) with extra environment variables on top.
pub fn openssl_env(args: &[&str], extra: &[(&str, &str)]) -> Output {
    run_openssl(args, true, extra)
}

/// Run `openssl <args>` with the caller's real AWS environment. Live tests only.
pub fn openssl_live(args: &[&str]) -> Output {
    run_openssl(args, false, &[])
}

/// [`openssl_live`] with `KMS_SIGNER_LOG=DEBUG`, so provider stage logs reach
/// stderr (used to assert which KMS API paths were taken).
pub fn openssl_live_logged(args: &[&str]) -> Output {
    run_openssl(args, false, &[("KMS_SIGNER_LOG", "DEBUG")])
}

/// [`pkey_on_pem`] with `KMS_SIGNER_LOG=ERROR`, so the provider's reason reaches
/// stderr.
pub fn pkey_on_pem_logged(pem: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["pkey", "-in", pem.to_str().expect("non-UTF-8 temp path")];
    args.extend_from_slice(&["-provider", "kmssigner", "-provider", "default"]);
    args.extend_from_slice(extra);
    openssl_env(&args, &[("KMS_SIGNER_LOG", "ERROR")])
}

/// `openssl pkeyutl -sign -inkey <pem> -in <input> -out <dir/sig> ...` with
/// both providers loaded. `sign_opts` carries the bit that actually differs
/// between tests (`-rawin`, `-digest sha384`, `-pkeyopt mu:1`, ...).
fn sign_pem(
    dir: &Path,
    pem: &Path,
    input: &Path,
    sign_opts: &[&str],
    offline: bool,
    extra: &[(&str, &str)],
) -> Output {
    let sig = dir.join("sig");
    let mut args = vec!["pkeyutl", "-sign"];
    args.extend_from_slice(sign_opts);
    args.extend_from_slice(&["-in", input.to_str().expect("non-UTF-8 temp path")]);
    args.extend_from_slice(&["-inkey", pem.to_str().expect("non-UTF-8 temp path")]);
    args.extend_from_slice(&["-provider", "kmssigner", "-provider", "default"]);
    args.extend_from_slice(&["-out", sig.to_str().expect("non-UTF-8 temp path")]);
    run_openssl(&args, offline, extra)
}

/// Sign offline: the Sign call fails locally (the KMS endpoint is a closed port)
/// instead of reaching a real account. Used by the "passes local checks" tests
/// with `assert_passes_local_checks`. The signature file is written under `dir`.
pub fn sign_with_pem(dir: &Path, pem: &Path, input: &Path, sign_opts: &[&str]) -> Output {
    sign_pem(dir, pem, input, sign_opts, true, &[])
}

/// [`sign_with_pem`] plus `KMS_SIGNER_LOG=DEBUG`, so tests can assert which
/// provider signing path ran (e.g. provider-computed ML-DSA mu).
pub fn sign_with_pem_logged(dir: &Path, pem: &Path, input: &Path, sign_opts: &[&str]) -> Output {
    sign_pem(
        dir,
        pem,
        input,
        sign_opts,
        true,
        &[("KMS_SIGNER_LOG", "DEBUG")],
    )
}

/// Sign with the caller's real AWS environment. Live tests only.
pub fn sign_with_pem_live(dir: &Path, pem: &Path, input: &Path, sign_opts: &[&str]) -> Output {
    sign_pem(dir, pem, input, sign_opts, false, &[])
}

/// Major version of the `openssl` binary under test (3 or 4), from
/// `openssl version`. Behavior that depends on the OpenSSL version (ML-DSA-MU
/// exists only in 4.x) branches on this.
pub fn openssl_major_version() -> u32 {
    let out = Command::new(openssl_bin())
        .arg("version")
        .output()
        .expect("spawn openssl version");
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .nth(1)
        .and_then(|v| v.split('.').next())
        .and_then(|m| m.parse().ok())
        .unwrap_or_else(|| panic!("cannot parse `openssl version`: {text}"))
}

/// Write `bytes` to `dir/<name>` and return the path (small input fixtures).
pub fn write_input(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).expect("write input");
    p
}

/// Generic OpenSSL wrapper errors that surface in place of the provider's own
/// message under a libcrypto mismatch (see `check_libcrypto_consistency`).
const GENERIC_WRAPPER_ERROR_MARKERS: &[&str] = &[
    "Public Key operation error",
    "Error initializing context",
    "Can't set parameter",
];

/// Assert the run was rejected LOCALLY: it failed AND stderr names the reason.
pub fn assert_local_reject(out: &Output, expect_stderr: &str, what: &str) {
    assert!(
        !out.status.success(),
        "{what}: expected local rejection but it succeeded\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    if !err.contains(expect_stderr) {
        if let Some(marker) = GENERIC_WRAPPER_ERROR_MARKERS
            .iter()
            .find(|m| err.contains(**m))
        {
            panic!(
                "{what}: expected stderr to contain {expect_stderr:?}, but got a generic \
                 OpenSSL wrapper error ({marker:?}) instead of the provider's own message - \
                 usually a libcrypto mismatch (OPENSSL_BIN={} vs the module's OPENSSL_LIB_DIR; \
                 see `check_libcrypto_consistency`). Full stderr:\n{err}",
                openssl_bin()
            );
        }
        panic!("{what}: expected stderr to contain {expect_stderr:?}\ngot: {err}");
    }
}

/// The run passed local checks and failed only at the KMS Sign call: it failed,
/// stderr has "failed to sign" (raised only when `kms.sign()` errors), and not
/// `forbidden_local_err`.
pub fn assert_passes_local_checks(out: &Output, forbidden_local_err: &str, what: &str) {
    let err = stderr(out);
    assert!(
        !out.status.success(),
        "{what}: the fake ARN cannot sign, but the run succeeded\nstdout: {}",
        stdout(out)
    );
    assert!(
        !err.to_lowercase()
            .contains(&forbidden_local_err.to_lowercase()),
        "{what}: expected to pass local validation and reach KMS, but was \
         rejected locally with {forbidden_local_err:?}\ngot: {err}"
    );
    assert!(
        err.contains("failed to sign"),
        "{what}: expected failure AT the KMS Sign call (\"failed to sign\"), got: {err}"
    );
}
