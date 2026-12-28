#!/usr/bin/env bash
# Fetch only the upstream trees used by the EFI and ADT build.
set -euo pipefail
cd "$(dirname "$0")/../.."
checkout() {
  local repo=$1 rev=$2 path=$3
  if [[ ! -e $path ]]; then
    git init -q "$path"
    git -C "$path" remote add origin "https://github.com/$repo.git"
    git -C "$path" fetch --depth=1 origin "$rev"
    git -C "$path" checkout --detach FETCH_HEAD
  fi
  if [[ $(git -C "$path" rev-parse HEAD) != "$rev" ]] || [[ -n $(git -C "$path" status --porcelain --untracked-files=no) ]]; then
    echo "Unexpected revision or local changes in $path. Use a clean sibling directory." >&2
    exit 1
  fi
}
checkout UniXNU/UniXNU 32f40716dffe7b051b6412dc8330e80bb00a63ca UniXNU
checkout microsoft/mu_basecore 6500085b307d2ff2b3631d58a53a48e6719a3a32 mu_basecore
git -C UniXNU submodule update --init --depth 1 drivers/DarwinBoot drivers/ArmDTPlatform drivers/ArmCpu kits/XnuPrelink
git -C mu_basecore submodule update --init --depth 1 MdePkg/Library/BaseFdtLib/libfdt \
  MdePkg/Library/MipiSysTLib/mipisyst BaseTools/Source/C/BrotliCompress/brotli
