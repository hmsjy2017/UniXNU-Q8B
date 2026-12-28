#!/usr/bin/env bash
# Kernel-only bring-up. No partitioning, flashing, IPSW or payload packaging.
set -euo pipefail
cd "$(dirname "$0")/.."
export UNIXNU="${UNIXNU:-$PWD/../UniXNU}"
if [[ "$(git -C "$UNIXNU" rev-parse HEAD)" != 32f40716dffe7b051b6412dc8330e80bb00a63ca ]]; then
    echo 'Use the pinned UniXNU checkout from scripts/checkout.sh.' >&2
    exit 1
fi
if [[ "$(uname -s)" == Darwin ]]; then
    xcodebuild -version
    xcrun --sdk iphoneos --show-sdk-path
    xcrun --sdk iphoneos --find ld-classic
else
    python3 "$UNIXNU/scripts/linux/setup-toolchain.py" --check
fi
for tool in clang git make cmake ninja unifdef; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
armcpu=$(python3 scripts/q8b_armcpu.py)
mode=${1:-kernel}
case "$mode" in
    kernel) config=q8b_macos_defconfig; output=host ;;
    prelink) config=q8b_prelink_defconfig; output=prelink-host ;;
    *) echo "Expected kernel or prelink" >&2; exit 2 ;;
esac
# With --os, UniXNU always picks package.defconfig. Use the board's pinned OS
# and the selected config in an isolated output tree for each mode.
args=(-D "$PWD" --out "$PWD/out/$output" --local-module "$armcpu")
"$UNIXNU/unixnu" defconfig "${args[@]}" "$config"
"$UNIXNU/unixnu" build kernel --skip-prelink "${args[@]}"
if [[ "$mode" == prelink ]]; then
    python3 scripts/prelink.py export
    exit 0
fi
kernel="$PWD/out/host/q8b/macos-27.3-26C5035r/q8b_macos/kernel/kernel.macho"
python3 - "$kernel" <<'PY'
from pathlib import Path
import sys,json,hashlib
sys.path.insert(0, 'scripts')
from ci_usb import inspect_macho
p = Path(sys.argv[1])
data = p.read_bytes()
record = json.loads(p.with_suffix('.json').read_text())
print('Standalone Mach-O', inspect_macho(data))
if record.get('mode')!='native-only' or hashlib.sha256(data).hexdigest()!=record.get('candidate_sha256'):
    raise SystemExit('Native kernel metadata mismatch')
print('Unbooted kernel candidate',p)
PY
