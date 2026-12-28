#!/usr/bin/env bash
set -euo pipefail
[[ $(uname -m) == arm64 ]] || { echo 'Use an Apple Silicon runner.' >&2; exit 1; }
# Prefer the revision used by the pinned upstream workflow, then latest stable 26.x.
export DEVELOPER_DIR="$(python3 - <<'PY'
from pathlib import Path
import re
versions = {}
for path in Path('/Applications').glob('Xcode_26*.app'):
    match = re.fullmatch(r'Xcode_(26(?:\.\d+)*)\.app',path.name)
    if match:
        versions[tuple(map(int, match[1].split('.')))] = path
if versions:
    print(versions.get((26,6),versions[max(versions)])/'Contents/Developer')
PY
)"
if [[ -z "$DEVELOPER_DIR" ]]; then
    unset DEVELOPER_DIR
    DEVELOPER_DIR="$(xcode-select -p)"
    export DEVELOPER_DIR
fi
echo "DEVELOPER_DIR=$DEVELOPER_DIR" >> "$GITHUB_ENV"
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
xcrun --sdk iphoneos --find mig
python3 --version
brew install llvm lld dtc cmake ninja pkgconf bison zstd
if ! command -v unifdef >/dev/null; then
    brew install unifdef
    echo "$(brew --prefix unifdef)/bin" >> "$GITHUB_PATH"
fi
df -h .
