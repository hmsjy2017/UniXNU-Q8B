#!/usr/bin/env python3
"""Make a separate developer EFI directory for a user-supplied UniXNU kernel."""
import argparse
import json
import os
import shutil
import struct
import tempfile
from pathlib import Path
import report


def stage(src, dst, kernel, cache, data, seed, smp, confirmed):
    with kernel.open('rb') as f:
        header = f.read(32)
    if len(header) != 32 or kernel.stat().st_size > 256 << 20:
        raise ValueError('invalid Mach-O size')
    magic, cpu, subtype, kind = struct.unpack_from('<4I', header)
    if (magic, cpu, subtype & 0xffffff, kind) != (0xfeedfacf, 0x100000c, 2, 2):
        raise ValueError('expected a thin ARM64e MH_EXECUTE from UniXNU')
    if cache and not 0 < cache.stat().st_size <= 16 << 20:
        raise ValueError('invalid trust cache size')
    if dst.exists():
        raise ValueError(f'{dst} exists, choose a new directory')
    dst.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=dst.parent) as temp:
        tmp = Path(temp)
        report.generate(data, tmp, smp, seed, bool(cache), confirmed)
        shutil.copytree(src/'EFI', tmp/'EFI')
        entry = tmp/'EFI/UniXNU'
        payload = entry/'Payloads/kernel.macho'
        shutil.copyfile(kernel, payload)
        shutil.copyfile(tmp/'kernel.macho.adt', payload.with_suffix('.macho.adt'))
        if cache:
            shutil.copyfile(cache, payload.with_suffix('.macho.trustcache'))
        with (entry/'unixnu.toml').open('a') as f:
            f.write('''
[[entry]]
id = "xnu"
title = "Q8B experimental XNU (no root volume)"
type = "xnu"
path = "Payloads/kernel.macho"
confirm = "Start experimental kernel?"
args = ''' + json.dumps(' '.join(report.BOARD['payload']['kernel_args'])) + '\n')
        dst.mkdir()
        (tmp/'EFI').rename(dst/'EFI')
    print('Staged development files in', dst)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('report', type=Path)
    p.add_argument('kernel', type=Path)
    p.add_argument('--cache', type=Path)
    p.add_argument('--out', type=Path, default=report.ROOT/'out/dev')
    p.add_argument('--smp', action='store_true')
    p.add_argument('--confirmed-q8b', action='store_true')
    args = p.parse_args()
    try:
        stage(report.ROOT/'out/usb', args.out, args.kernel, args.cache,
              report.parse(args.report.read_text(encoding='ascii')),
              os.getenv('UNIXNU_UNIQUE_CHIP_ID', '0'), args.smp, args.confirmed_q8b)
    except (OSError, ValueError) as error:
        p.error(str(error))
