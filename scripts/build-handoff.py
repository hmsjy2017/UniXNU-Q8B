#!/usr/bin/env python3
"""Build a standalone Q8B boot-ABI probe and pair it with a measured UniXNU ADT."""
import os
import shutil
import subprocess
import argparse
from pathlib import Path
from struct import pack
import report

root = report.ROOT
out = root / 'out/v02'
upstream = Path(os.getenv('UNIXNU', root.parent/'UniXNU')).resolve()
def run(*args):
    subprocess.run(args, cwd=root, check=True)

def build(path, irq=False, virt=False):
    data = report.parse(path.read_text(encoding='ascii'))
    if data.get('board') != ['1'] or 'gop' not in data:
        raise ValueError('need a Q8B report with GOP')
    # Diagnostic only. Never re-use this sidecar or its dummy ID for an OS install.
    report.generate(data, out, False, '1')
    driver = upstream/'drivers/DarwinBoot/DarwinBootPkg/Driver'
    flags = ['--target=aarch64-none-elf', '-march=armv8.3-a', '-mgeneral-regs-only',
             '-ffixed-x28', '-ffreestanding', '-fno-stack-protector', '-mstrict-align', '-fpie',
             '-fno-unwind-tables', '-Wall', '-Wextra', '-Werror', '-Os']
    if irq:
        flags.append('-DQ8B_IRQ')
    if virt:
        flags.append('-DQEMU_VIRT')
    for f in ('entry.S','check.c'):
        run('clang', *flags, '-I', driver, '-c', 'handoff/'+f, '-o', out/(f+'.o'))
    run('ld.lld', '-T', 'handoff/layout.ld', '--oformat=binary', out/'entry.S.o',
        out/'check.c.o', '-o', out/'check.bin')
    code = (out/'check.bin').read_bytes()
    if not 0 < len(code) <= 0x7000:
        raise ValueError('image overlaps translation tables')
    base = 0xfffffe0008000000
    header = pack('<8I', 0xfeedfacf, 0x100000c, 2, 2, 2, 72+288, 0, 0)
    seg = pack('<II16s4Q4I', 0x19, 72, b'__TEXT', base, 0x20000, 0, 0x20000, 5, 5, 0, 0)
    thread = pack('<4I', 5, 288, 6, 68) + bytes(256) + pack('<QQ', base+4096, 0)
    image = ((header+seg+thread).ljust(4096, b'\0')+code).ljust(0x20000, b'\0')
    usb = out/'usb/EFI'
    for name in ('BOOT/BOOTAA64.EFI', 'UniXNU/Drivers/DarwinBoot.efi', 'UniXNU/Payloads/Q8bProbe.efi'):
        (usb/name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root/'out/usb/EFI'/name, usb/name)
    payloads = usb/'UniXNU/Payloads'
    (payloads/'check.macho').write_bytes(image)
    shutil.copyfile(out/'kernel.macho.adt', payloads/'check.macho.adt')
    shutil.copyfile(root/'handoff'/('v03.toml' if irq else 'unixnu.toml'), usb/'UniXNU/unixnu.toml')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--irq', action='store_true', help='Q8B v0.3 timer IRQ probe')
    mode.add_argument('--virt-irq', action='store_true', help='QEMU virt only, never use on a board')
    opt = parser.parse_args()
    if opt.irq or opt.virt_irq:
        out = root/('out/virt03' if opt.virt_irq else 'out/v03')
    build(opt.report, opt.irq or opt.virt_irq, opt.virt_irq)
