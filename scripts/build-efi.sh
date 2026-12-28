#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
: "${UNIXNU:=$root/../UniXNU}"
: "${UNIXNU_EDK2:=$root/../mu_basecore}"
export UNIXNU_EDK2=$(realpath "$UNIXNU_EDK2")
unixnu=$(realpath "$UNIXNU")
export WORKSPACE="$root/out/edk"
export UNIXNU_BUILD_DIR="$WORKSPACE"
export CLANG_BIN="${CLANG_BIN:-$(dirname "$(command -v clang)")/}"
export JOBS="${JOBS:-4}"
mkdir -p "$WORKSPACE"
# Upstream prepares BaseTools and Conf. Overlay the two extra INFs in the build directory.
bash "$unixnu/package/build.sh" -b RELEASE
cp -R "$unixnu/drivers/DarwinBoot/DarwinBootPkg" "$WORKSPACE/"
patch --batch -d "$WORKSPACE" -p1 < patches/darwinboot/q8b-window.patch
export PACKAGES_PATH="$root:$unixnu/package:$UNIXNU_EDK2"
export EDK_TOOLS_PATH="$UNIXNU_EDK2/BaseTools"
export CONF_PATH="$WORKSPACE/Build/Conf"
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$EDK_TOOLS_PATH/Source/C/bin:$PATH"
export PYTHON_COMMAND=python3
sed '/^\[Components\]/,$d' "$unixnu/package/UniXNUPkg/UniXNUPkg.dsc" > "$WORKSPACE/Q8b.dsc"
cat >> "$WORKSPACE/Q8b.dsc" <<'DSC'
[Components]
  UniXNUPkg/Application/UniXNU/UniXNU.inf
  DarwinBootPkg/Driver/DarwinBoot.inf
  Q8bPkg/Q8bProbe.inf
DSC
(cd "$WORKSPACE" && build -p Q8b.dsc -a AARCH64 -t CLANGPDB -b RELEASE -n "$JOBS")
bin="$WORKSPACE/Build/UniXNU/RELEASE_CLANGPDB/AARCH64"
efi="$root/out/usb/EFI"
mkdir -p "$efi/BOOT" "$efi/UniXNU/Drivers" "$efi/UniXNU/Payloads"
cp "$bin/UniXNU.efi" "$efi/BOOT/BOOTAA64.EFI"
cp "$bin/DarwinBoot.efi" "$efi/UniXNU/Drivers/"
cp "$bin/Q8bProbe.efi" "$efi/UniXNU/Payloads/"
cp Q8bPkg/unixnu.toml "$efi/UniXNU/"
