#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export UNIXNU="${UNIXNU:-$PWD/../UniXNU}"
"$UNIXNU/unixnu" defconfig -D "$PWD" --out "$PWD/out/host" --os macos-27 q8b_macos_defconfig
"$UNIXNU/unixnu" status -D "$PWD" --out "$PWD/out/host" --os macos-27 >out/status.txt
grep -E '^(profile|component)' out/status.txt
python3 "$UNIXNU/scripts/porting-record.py" check --device "$PWD"
python3 -m unittest discover -s tests -v -b
