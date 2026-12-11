#!/usr/bin/env bash
# Build the KMS OpenSSL provider and stage it as build/kmssigner.dylib so
# OpenSSL can load it with `OPENSSL_MODULES=./build -provider kmssigner`.
#
# OpenSSL location (in priority order):
#   OPENSSL_LIB_DIR   explicit libcrypto dir — wins if set
#   OPENSSL_PREFIX    convenience: derives OPENSSL_LIB_DIR=<prefix>/lib64|lib
#   (neither)         build.rs falls back to Homebrew / linker default
set -euo pipefail

cd "$(dirname "$0")"

# Derive the libcrypto dir from a single OPENSSL_PREFIX unless
# OPENSSL_LIB_DIR was set explicitly (explicit always wins). Auto-detect
# lib64 vs lib. build.rs reads OPENSSL_LIB_DIR, so export it.
if [[ -z "${OPENSSL_LIB_DIR:-}" && -n "${OPENSSL_PREFIX:-}" ]]; then
    for d in "$OPENSSL_PREFIX/lib64" "$OPENSSL_PREFIX/lib"; do
        if [[ -d "$d" ]]; then export OPENSSL_LIB_DIR="$d"; break; fi
    done
    if [[ -z "${OPENSSL_LIB_DIR:-}" ]]; then
        echo "error: OPENSSL_PREFIX=$OPENSSL_PREFIX has no lib64/ or lib/ dir" >&2
        exit 1
    fi
fi

cargo build --release "$@"

mkdir -p build
case "$(uname -s)" in
    Darwin) SRC=target/release/libkmssigner.dylib; DST=build/kmssigner.dylib ;;
    *)      SRC=target/release/libkmssigner.so;    DST=build/kmssigner.so ;;
esac

cp "$SRC" "$DST"
echo "Provider module staged at: $DST"

# Remember the OpenSSL location used for this build so install.sh can reuse
# it (install.sh env vars still override). Record OPENSSL_PREFIX only when
# the build was driven by it — a prefix lets install.sh derive both the
# binary and the lib dir. OPENSSL_LIB_DIR is recorded whenever known, for
# install.sh's libcrypto-match check. Lives under build/ (gitignored).
{
    [[ -n "${OPENSSL_PREFIX:-}"  ]] && echo "OPENSSL_PREFIX=$OPENSSL_PREFIX"
    [[ -n "${OPENSSL_LIB_DIR:-}" ]] && echo "OPENSSL_LIB_DIR=$OPENSSL_LIB_DIR"
} > build/build-env
[[ -s build/build-env ]] || rm -f build/build-env   # nothing to remember

# Report which libcrypto the module was built against, and why that dir
# was chosen (the build script's resolution rule).
RESOLVE=$(grep -rhs --include=output --include=stdout '^built against libcrypto in: ' \
    target/release/build | sed 's/^built against libcrypto in: //' | tail -1 || true)
if [[ -n "$RESOLVE" ]]; then echo "Built against libcrypto in: $RESOLVE"; fi