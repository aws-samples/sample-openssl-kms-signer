#!/usr/bin/env bash
# Install the KMS provider module into the local OpenSSL installation so it
# loads without OPENSSL_MODULES:
#
#   ./install.sh                 # install into `openssl version -m` dir
#   ./install.sh /path/to/dir    # install into an explicit modules dir
#   ./install.sh --uninstall     # remove from every recorded install dir
#   ./install.sh --uninstall DIR # remove from an explicit dir
#
# Each install records its target dir in build/install-manifest, so a bare
# `--uninstall` cleans up every location without being told where (and
# without needing the openssl binary). If the manifest is absent it falls
# back to `openssl version -m`.
#
# OpenSSL location (in priority order):
#   OPENSSL_BIN      explicit openssl binary — wins if set
#   OPENSSL_PREFIX   convenience: derives OPENSSL_BIN=<prefix>/bin/openssl and
#                    prepends <prefix>/lib64|lib to LD_LIBRARY_PATH so a
#                    non-default-path install can start
#   build/build-env  remembered from the last build.sh run (used only for
#                    values not set explicitly above)
#   (none)           `openssl` on PATH
#
# The module must be built against the SAME libcrypto as the target openssl
# binary (build.rs default is the newest Homebrew OpenSSL — the bare
# `openssl` formula, then openssl@4, then openssl@3; override with
# OPENSSL_LIB_DIR or OPENSSL_PREFIX). Loading a module linked to a different
# libcrypto puts two crypto libraries into one process — refuse to install
# in that case.
set -euo pipefail

cd "$(dirname "$0")"

# Fallback to the OpenSSL location remembered by build.sh (build/build-env),
# but only for values not already set explicitly on this call — an env var
# passed to install.sh always overrides what the build recorded.
if [[ -f build/build-env ]]; then
    while IFS='=' read -r key val; do
        [[ -n "$key" ]] || continue
        case "$key" in
            OPENSSL_PREFIX)  [[ -z "${OPENSSL_PREFIX:-}"  ]] && export OPENSSL_PREFIX="$val" ;;
            OPENSSL_LIB_DIR) [[ -z "${OPENSSL_LIB_DIR:-}" ]] && export OPENSSL_LIB_DIR="$val" ;;
        esac
    done < build/build-env
fi

# Convenience: derive the binary and loader path from a single OPENSSL_PREFIX
# unless OPENSSL_BIN was set explicitly (explicit always wins). Prepend the
# prefix's lib dir so a /opt-style openssl can find its own libs when run.
if [[ -n "${OPENSSL_PREFIX:-}" ]]; then
    : "${OPENSSL_BIN:=$OPENSSL_PREFIX/bin/openssl}"
    for d in "$OPENSSL_PREFIX/lib64" "$OPENSSL_PREFIX/lib"; do
        if [[ -d "$d" ]]; then
            export LD_LIBRARY_PATH="$d${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            break
        fi
    done
fi

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

case "$(uname -s)" in
    Darwin) MODULE=kmssigner.dylib ;;
    *)      MODULE=kmssigner.so ;;
esac

# Records every directory this script has installed the module into, one
# absolute path per line, so `--uninstall` (no args) can clean up without
# being told where — and without needing the openssl binary. Lives under
# build/ (gitignored), alongside the staged module.
MANIFEST="build/install-manifest"

# Absolutize a possibly-relative dir without requiring it to exist yet.
abspath() {
    local d="$1"
    if [[ -d "$d" ]]; then (cd "$d" && pwd -P); else echo "$d"; fi
}

# Append DIR to the manifest unless already present (dedup, order-preserving).
manifest_add() {
    local dir; dir=$(abspath "$1")
    mkdir -p "$(dirname "$MANIFEST")"
    if [[ ! -f "$MANIFEST" ]] || ! grep -qxF "$dir" "$MANIFEST"; then
        echo "$dir" >> "$MANIFEST"
    fi
}

# Remove DIR from the manifest (used after a successful uninstall of that dir).
manifest_remove() {
    local dir; dir=$(abspath "$1")
    [[ -f "$MANIFEST" ]] || return 0
    grep -vxF "$dir" "$MANIFEST" > "$MANIFEST.tmp" 2>/dev/null || true
    if [[ -s "$MANIFEST.tmp" ]]; then mv "$MANIFEST.tmp" "$MANIFEST"; else rm -f "$MANIFEST.tmp" "$MANIFEST"; fi
}

# Resolve the target modules directory
resolve_modulesdir() {
    "$OPENSSL_BIN" version -m 2>/dev/null | sed -n 's/^MODULESDIR: "\(.*\)"/\1/p'
}

if [[ "${1:-}" == "--uninstall" ]]; then
    if [[ -n "${2:-}" ]]; then
        # Explicit dir: remove from exactly that dir, then prune it from the
        # manifest. No binary consulted.
        rm -f "$2/$MODULE"
        echo "Removed $2/$MODULE"
        manifest_remove "$2"
        exit 0
    fi

    # No dir given. Prefer the manifest — remove from every dir we recorded,
    # needing neither the binary nor the caller to remember where. This is
    # what makes uninstall "just work" after any install.
    if [[ -s "$MANIFEST" ]]; then
        while IFS= read -r dir; do
            [[ -n "$dir" ]] || continue
            rm -f "$dir/$MODULE"
            echo "Removed $dir/$MODULE"
        done < "$MANIFEST"
        rm -f "$MANIFEST"
        exit 0
    fi

    # No manifest: fall back to asking the binary for MODULESDIR.
    MODULESDIR=$(resolve_modulesdir) || true
    if [[ -z "$MODULESDIR" ]]; then
        echo "error: nothing recorded in $MANIFEST and could not determine" >&2
        echo "       MODULESDIR from '$OPENSSL_BIN version -m'." >&2
        echo "       Pass the dir explicitly: ./install.sh --uninstall /path/to/dir" >&2
        exit 1
    fi
    rm -f "$MODULESDIR/$MODULE"
    echo "Removed $MODULESDIR/$MODULE"
    exit 0
fi

# If a modules dir is passed explicitly, use it verbatim and skip every
# binary-dependent step (MODULESDIR discovery, the OpenSSL-3.x version
# guard, and the macOS libcrypto-prefix check) — the caller has opted out
# of asking the binary, so we must not touch it.
EXPLICIT_DIR=0
if [[ -n "${1:-}" ]]; then
    MODULESDIR="$1"
    EXPLICIT_DIR=1
else
    MODULESDIR=$(resolve_modulesdir) || true
fi
if [[ -z "$MODULESDIR" ]]; then
    echo "error: could not determine MODULESDIR from '$OPENSSL_BIN version -m'" >&2
    exit 1
fi

# Ensure the openssl binary supports providers (LibreSSL does not).
# Skipped when the modules dir was given explicitly (no binary consulted).
# Providers require OpenSSL >= 3.5 (this includes 4.x). Accept "OpenSSL M.m..."
# with M>=4, or M==3 && m>=5; reject LibreSSL (no "OpenSSL " prefix) and older.
if [[ "$EXPLICIT_DIR" -eq 0 ]]; then
    ver_line="$("$OPENSSL_BIN" version 2>/dev/null)"
    # Extract "major minor" from a leading "OpenSSL <major>.<minor>...".
    read -r ver_major ver_minor < <(
        printf '%s\n' "$ver_line" \
            | sed -n 's/^OpenSSL \([0-9]\{1,\}\)\.\([0-9]\{1,\}\).*/\1 \2/p'
    )
    if [[ -z "$ver_major" ]] \
        || [[ "$ver_major" -lt 3 ]] \
        || { [[ "$ver_major" -eq 3 ]] && [[ "$ver_minor" -lt 5 ]]; }; then
        echo "error: '$OPENSSL_BIN' is not OpenSSL 3.5+ ($ver_line)." >&2
        echo "       Providers require OpenSSL 3.5 or newer (including 4.x). On" >&2
        echo "       macOS, /usr/bin/openssl is LibreSSL — use the Homebrew" >&2
        echo "       openssl or set OPENSSL_BIN." >&2
        exit 1
    fi
fi

[[ -f "build/$MODULE" ]] || ./build.sh

# Sanity check on macOS: the module's linked libcrypto must belong to the
# same OpenSSL installation as the target binary. Skipped for an explicit
# modules dir, where no target prefix can be derived from the binary.
if [[ "$EXPLICIT_DIR" -eq 0 && "$(uname -s)" == "Darwin" ]]; then
    LINKED=$(otool -L "build/$MODULE" | awk '/libcrypto/ {print $1; exit}')
    # MODULESDIR is <prefix>/lib/ossl-modules — compare real prefixes
    TARGET_PREFIX=$(cd "$MODULESDIR/../.." && pwd -P)
    LINKED_PREFIX=$(cd "$(dirname "$LINKED")/.." && pwd -P)
    if [[ "$TARGET_PREFIX" != "$LINKED_PREFIX" ]]; then
        echo "error: module links libcrypto from:  $LINKED_PREFIX" >&2
        echo "       but target openssl lives in:  $TARGET_PREFIX" >&2
        echo "       Rebuild with OPENSSL_LIB_DIR=$TARGET_PREFIX/lib ./build.sh" >&2
        exit 1
    fi
fi

install -m 0755 "build/$MODULE" "$MODULESDIR/$MODULE"
echo "Installed $MODULE to $MODULESDIR"
manifest_add "$MODULESDIR"
echo
if [[ "$EXPLICIT_DIR" -eq 0 ]]; then
    echo "Test it (no OPENSSL_MODULES needed):"
    echo "  $OPENSSL_BIN list -providers -provider kmssigner"
else
    echo "Installed into an explicit dir; point your OpenSSL 3.5+ at it, e.g.:"
    echo "  <your-openssl> list -provider-path $MODULESDIR -provider kmssigner"
fi
