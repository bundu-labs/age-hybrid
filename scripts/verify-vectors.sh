#!/bin/sh
# Verify that tests/testdata/cctv-age is byte-identical to age/testdata in C2SP/CCTV at the
# commit recorded in tests/testdata/cctv-age/README.md. Needs git and network access.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
commit=$(grep -o '`[0-9a-f]\{40\}`' "$here/tests/testdata/cctv-age/README.md" | head -1 | tr -d '`')
[ -n "$commit" ] || { echo "no commit recorded in tests/testdata/cctv-age/README.md" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone --quiet https://github.com/C2SP/CCTV.git "$tmp/cctv"
git -C "$tmp/cctv" checkout --quiet "$commit"
# Only our README.md is allowed to differ.
diff -r -x README.md "$tmp/cctv/age/testdata" "$here/tests/testdata/cctv-age"
echo "vectors match C2SP/CCTV at $commit"
