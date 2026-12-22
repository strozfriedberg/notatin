#!/usr/bin/env bash
#
# Build reg_compare and reg_dump with the `optimized` profile for the host
# platform. Run it on Linux for the Linux binaries and on Windows (Git Bash)
# for the .exe files; there is no cross-compilation.
#
#   - Linux:   target/optimized/{reg_compare,reg_dump}
#   - Windows: target/optimized/{reg_compare,reg_dump}.exe
#
# Refuses to build if any tracked file has uncommitted changes, so the output
# always corresponds to a known commit. Untracked scratch files do not block
# the build but are listed.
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

commit="$(git rev-parse --short HEAD)"
echo "building release at commit ${commit}"

target_dir="${CARGO_TARGET_DIR:-target}"
exe=""
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) exe=".exe" ;;
esac

# 2. Build (LTO is on for the optimized profile, so this is not quick).
cargo build --profile optimized --features build-binary --bins

# 3. Report where everything landed.
echo
echo "built at commit ${commit}:"
for bin in reg_compare reg_dump; do
    path="${target_dir}/optimized/${bin}${exe}"
    echo "  ${path}"
    "${path}" --version | sed 's/^/    /'
done
