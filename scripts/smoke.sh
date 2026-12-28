#!/usr/bin/env bash
# Only the copy of the USB files in a new temporary FAT image is writable.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "$PWD/out/virt.XXXXXX")
img="$tmp/usb.img"
log="$tmp/serial.log"
echo "QEMU output in $tmp"
mkfs.fat -F 32 -n Q8BTEST -C "$img" 65536
mcopy -i "$img" -s out/usb/EFI ::/
marker="Report saved"
if [[ ${1:-} == handoff ]]; then
  marker="VIRT PASS"
  python3 tests/virt.py "$tmp"
  mcopy -o -i "$img" "$tmp/unixnu.toml" ::/EFI/UniXNU/
  mcopy -i "$img" "$tmp/kernel.macho" "$tmp/kernel.macho.adt" ::/EFI/UniXNU/Payloads/
fi
qemu-system-aarch64 -machine virt,gic-version=3 -cpu max -accel tcg -m 2304 -smp 2 \
  -bios "${QEMU_EFI:-/usr/share/qemu-efi-aarch64/QEMU_EFI.fd}" -nodefaults \
  -display none -serial "file:$log" -nic none -no-reboot -monitor none \
  -drive if=none,file="$img",format=raw,id=disk -device virtio-blk-pci,drive=disk &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for n in {1..90}; do
  if grep -qE "$marker|VIRT FAIL" "$log" 2>/dev/null; then break; fi
  kill -0 "$pid" || break
  sleep 1
done
kill "$pid" 2>/dev/null || true
wait "$pid" || true
trap - EXIT
tail -c 1200 "$log"
grep -q "$marker" "$log"
if [[ ${1:-} == handoff ]]; then exit 0; fi
mcopy -i "$img" ::/Q8B000.TXT "$tmp/REPORT.TXT"
grep -q 'loader 1' "$tmp/REPORT.TXT"
grep -q '^end ' "$tmp/REPORT.TXT"
echo "PASS UniXNU -> DarwinBoot protocol -> Q8bProbe -> FAT report"
