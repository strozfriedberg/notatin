#!/usr/bin/env bash
#
# Build reg_compare and reg_dump with the `optimized` profile for Linux and
# Windows:
#
#   - Linux:   target/optimized/{reg_compare,reg_dump}
#   - Windows: target/x86_64-pc-windows-msvc/optimized/{reg_compare,reg_dump}.exe
#
# Refuses to build if any tracked file has uncommitted changes, so the embedded
# hash always identifies the exact source. Untracked scratch files do not block
# the build but are listed.
#
# Windows is cross-compiled with cargo-xwin (`cargo install cargo-xwin`), which
# also needs clang-cl and llvm-lib for the C dependency (libxlsxwriter):
# `apt install clang lld llvm` on Debian/Ubuntu.
#
# Usage: scripts/build-release.sh
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# 1. Clean tree (tracked files only).
if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "error: uncommitted changes to tracked files; commit or stash first:" >&2
    git status --short --untracked-files=no >&2
    exit 1
fi

untracked="$(git ls-files --others --exclude-standard)"
if [[ -n "$untracked" ]]; then
    echo "note: ignoring untracked files (not part of the build):" >&2
    sed 's/^/  /' <<<"$untracked" >&2
    echo >&2
fi

if ! cargo xwin --version >/dev/null 2>&1; then
    echo "error: cargo-xwin is not installed (cargo install cargo-xwin)" >&2
    exit 1
fi

# cc-rs needs clang-cl and llvm-lib for the libxlsxwriter C sources. Debian and
# Ubuntu install only versioned names (clang-cl-18, llvm-lib-18) on PATH; the
# unversioned ones live in /usr/lib/llvm-*/bin.
for tool in clang-cl llvm-lib; do
    if ! command -v "$tool" >/dev/null; then
        llvm_bin="$(ls -d /usr/lib/llvm-*/bin 2>/dev/null | sort -V | tail -1)"
        if [[ -z "$llvm_bin" || ! -x "${llvm_bin}/${tool}" ]]; then
            echo "error: ${tool} not found; install clang and llvm (cargo-xwin needs them for libxlsxwriter)" >&2
            exit 1
        fi
        export PATH="${llvm_bin}:${PATH}"
    fi
done

commit="$(git rev-parse --short HEAD)"
echo "building release at commit ${commit}"

target_dir="${CARGO_TARGET_DIR:-target}"
windows_target=x86_64-pc-windows-msvc

# 3. Build (LTO is on for the optimized profile, so this is not quick).
cargo build --profile optimized --features build-binary --bins
cargo xwin build --profile optimized --features build-binary --bins --target "$windows_target"

# 4. Report where everything landed.
echo
echo "built at commit ${commit}:"
for bin in reg_compare reg_dump; do
    echo "  ${target_dir}/optimized/${bin}"
    echo "  ${target_dir}/${windows_target}/optimized/${bin}.exe"
done
