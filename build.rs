// Link the provider module against libcrypto.
//
// libcrypto location, resolved in priority order:
//   1. OPENSSL_LIB_DIR (explicit override, all platforms).
//   2. macOS: `brew --prefix` for the newest installed keg (`openssl`,
//      then `openssl@4`, `openssl@3`), matching the default `openssl` binary.
//   3. macOS: well-known Homebrew paths, if the brew query found nothing.
// Pin a specific keg with OPENSSL_LIB_DIR (e.g. @3 while @4 is installed).
//
// On Linux the Homebrew tiers are compiled out: with OPENSSL_LIB_DIR unset,
// no `-L` is emitted and `-lcrypto` resolves on the linker's default path
// (where the distro -devel/-dev package installs libcrypto).

use std::env;
#[cfg(target_os = "macos")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

/// `brew --prefix <formula>` -> `<prefix>/lib`, if brew exists and the
/// formula is installed with a real lib dir.
#[cfg(target_os = "macos")]
fn brew_formula_lib_dir(formula: &str) -> Option<String> {
    let out = Command::new("brew")
        .args(["--prefix", formula])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let prefix = String::from_utf8(out.stdout).ok()?;
    let lib = format!("{}/lib", prefix.trim());
    Path::new(&lib).exists().then_some(lib)
}

/// First Homebrew OpenSSL lib dir that resolves, newest formula first.
#[cfg(target_os = "macos")]
fn brew_openssl_lib_dir() -> Option<(String, &'static str)> {
    for formula in ["openssl", "openssl@4", "openssl@3"] {
        if let Some(lib) = brew_formula_lib_dir(formula) {
            return Some((lib, formula));
        }
    }
    None
}

/// Resolve libcrypto on macOS via Homebrew (tiers 2-3). Returns `true` if a
/// dir was found and wired up. Only reached when OPENSSL_LIB_DIR is unset.
#[cfg(target_os = "macos")]
fn resolve_macos_homebrew() -> bool {
    // Tier 2: ask brew, newest formula first.
    if let Some((dir, formula)) = brew_openssl_lib_dir() {
        println!("built against libcrypto in: {dir} (source: brew --prefix {formula})");
        use_lib_dir(&dir);
        return true;
    }

    // Tier 3: fall back to predefined Homebrew locations when the Tier-2 `brew` query found nothing.
    for candidate in [
        "/opt/homebrew/opt/openssl@4/lib",
        "/opt/homebrew/opt/openssl@3/lib",
        "/usr/local/opt/openssl@4/lib",
        "/usr/local/opt/openssl@3/lib",
    ] {
        if Path::new(candidate).exists() {
            println!("built against libcrypto in: {candidate} (source: well-known Homebrew path)");
            use_lib_dir(candidate);
            return true;
        }
    }
    false
}

/// libcrypto filenames we recognize across platforms: the versioned
/// macOS/Linux libraries and the unversioned symlink. Shared by the relink
/// trigger and the OPENSSL_LIB_DIR sanity check so the two never drift.
const LIBCRYPTO_NAMES: [&str; 4] = [
    "libcrypto.dylib",
    "libcrypto.3.dylib",
    "libcrypto.4.dylib",
    "libcrypto.so",
];

/// True if `dir` contains any recognized `libcrypto.*` file.
fn libcrypto_present_in(dir: &str) -> bool {
    LIBCRYPTO_NAMES
        .iter()
        .any(|name| std::path::Path::new(&format!("{dir}/{name}")).exists())
}

/// Force a relink when the resolved libcrypto changes identity (e.g. flipping
/// openssl@3 <-> openssl@4). `rerun-if-env-changed=OPENSSL_LIB_DIR` alone
/// misses a 4.0 -> 3.6 -> 4.0 flip, so emit `rerun-if-changed` on the actual
/// library file (its path/mtime/content differ per keg).
fn emit_rerun_on_libcrypto(dir: &str) {
    // Trigger a relink if any recognized libcrypto.* in the dir changes identity.
    for name in LIBCRYPTO_NAMES {
        let p = format!("{dir}/{name}");
        if std::path::Path::new(&p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }
}

/// Emit the link-search path and the libcrypto-identity rerun trigger for the
/// resolved dir. Single choke point so every resolution branch stays in sync.
fn use_lib_dir(dir: &str) {
    println!("cargo:rustc-link-search=native={dir}");
    emit_rerun_on_libcrypto(dir);
}

fn main() {
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");

    // Tier 1 (all platforms): explicit override always wins.
    // Resolution trace below is visible with `cargo build -vv`.
    //
    // An empty OPENSSL_LIB_DIR is treated as unset (fall through to normal
    // resolution) rather than emitting a useless `-L`. A set-but-pointing-at-
    // nothing dir is honored (the user owns the override - the dir may be
    // populated by a later step), but we warn if it has no libcrypto so the
    // otherwise-cryptic "cannot find -lcrypto" link error is pre-explained.
    if let Ok(raw) = env::var("OPENSSL_LIB_DIR") {
        let dir = raw.trim();
        if !dir.is_empty() {
            println!("built against libcrypto in: {dir} (source: OPENSSL_LIB_DIR)");
            if !libcrypto_present_in(dir) {
                println!(
                    "cargo:warning=OPENSSL_LIB_DIR={dir} contains no libcrypto.* \
                     (looked for libcrypto.dylib/.3.dylib/.4.dylib/.so). If linking fails with \
                     \"cannot find -lcrypto\"/\"library 'crypto' not found\", point \
                     OPENSSL_LIB_DIR at an OpenSSL 3.5+ lib directory."
                );
            }
            use_lib_dir(dir);
            println!("cargo:rustc-link-lib=dylib=crypto");
            return;
        }
        // empty -> fall through to Tier 2/3 (or linker default) as if unset.
    }

    // Tiers 2-3 are macOS-only (Homebrew libcrypto is keg-only and off the
    // linker's default path). On other platforms they are compiled out.
    #[cfg(target_os = "macos")]
    let resolved = resolve_macos_homebrew();
    #[cfg(not(target_os = "macos"))]
    let resolved = false;

    if !resolved {
        // Linux, or macOS with no Homebrew OpenSSL: emit no `-L` and let
        // the linker's default search path find libcrypto (correct for
        // distro `-devel` installs; see the file header).
        println!(
            "built against libcrypto in: linker default search path (no explicit dir emitted)"
        );
        // No `-L` emitted; the linker decides if libcrypto is findable. Warn
        // now with the platform remedy in case "-lcrypto" fails to resolve.
        #[cfg(target_os = "macos")]
        println!(
            "cargo:warning=No OPENSSL_LIB_DIR and no Homebrew OpenSSL found. If linking fails, \
             run `brew install openssl` or set OPENSSL_LIB_DIR to an OpenSSL 3.5+ lib dir."
        );
        #[cfg(not(target_os = "macos"))]
        println!(
            "cargo:warning=No OPENSSL_LIB_DIR set. If linking fails, install the OpenSSL dev \
             package (openssl-devel / libssl-dev) or set OPENSSL_LIB_DIR."
        );
    }

    println!("cargo:rustc-link-lib=dylib=crypto");
}
