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
else
    python3 "$UNIXNU/scripts/linux/setup-toolchain.py" --check
fi
for tool in clang git make cmake ninja unifdef; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
armcpu=$(python3 scripts/q8b_armcpu.py)
args=(-D "$PWD" --out "$PWD/out/host" --os macos-27 --local-module "$armcpu")
"$UNIXNU/unixnu" defconfig "${args[@]}" q8b_macos_defconfig
"$UNIXNU/unixnu" build kernel --skip-prelink "${args[@]}"
kernel="$PWD/out/host/q8b/macos-27.3-26C5035r/q8b_macos/kernel/kernel.macho"
python3 - "$kernel" <<'PY'
from pathlib import Path
import sys,struct,json,hashlib
p = Path(sys.argv[1])
data = p.read_bytes()
record = json.loads(p.with_suffix('.json').read_text())
magic,cpu,sub,kind = struct.unpack_from('<IIII',data)
if (magic,cpu,sub&0xffffff,kind)!=(0xfeedfacf,0x100000c,2,2):
    raise SystemExit('Expected a thin arm64e MH_EXECUTE')
if record.get('mode')!='native-only' or hashlib.sha256(data).hexdigest()!=record.get('candidate_sha256'):
    raise SystemExit('Native kernel metadata mismatch')
print('Unbooted kernel candidate',p)
PY
