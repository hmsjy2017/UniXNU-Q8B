#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check.sh
python3 scripts/ci_usb.py --check
if [[ ! -d out/xnu-src/.git ]]; then
    git init -q out/xnu-src
fi
rev=ac9718fb1af618d5ce8678d0dc6e8a58f252216f
if ! git -C out/xnu-src cat-file -e "$rev^{commit}" 2>/dev/null; then
    git -C out/xnu-src fetch --depth=1 https://github.com/apple-oss-distributions/xnu.git "$rev"
fi
# A depth-one fetch initially leaves only FETCH_HEAD. Make the revision visible to git clone.
if ! git -C out/xnu-src rev-parse --verify HEAD >/dev/null 2>&1; then
    git -C out/xnu-src checkout --quiet --detach "$rev"
fi
python3 scripts/check-xnu.py out/xnu-src
