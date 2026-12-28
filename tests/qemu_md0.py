"""Exercise a staged --md0-probe collection on QEMU virt without booting UEFI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

from test_port import decode
from ci_usb import BOARD, MD0_ARGS, MD0_PATH, MD0_SIZE, UP, require
from collection import KERNEL, ROOTS, check_collection
from prelink import STORAGE, select_kit

PA, WINDOW, PAGE = 0x101004000, 1 << 30, 16384


def align(n):
    return (n + PAGE - 1) & -PAGE


def handoff(tree, disk_pa):
    """Patch only the in-memory copy. Validate the board addresses before replacing them."""
    chosen = decode(tree)['chosen']
    require(chosen['memory-map'] == {'RAMDisk': bytes(16)} and
            chosen['ephemeral-storage'] == struct.pack('<I', 1) and
            chosen['kernel-ctrr-to-be-enabled'] == bytes(4), 'wrong md0 ADT')
    for name, old, new in [
        ('dram-base', (4 << 30,), (PA,)),
        ('dram-size', (12 << 30,), (WINDOW,)),
        ('RAMDisk', (0, 0), (disk_pa, MD0_SIZE)),
        ('ranges', (0, 0x17000000, 0x1000000), (0, 0x08000000, 0x1000000)),
        ('reg', (0xa00000, 0x10000, 0xa60000, 0x100000), (0, 0x10000, 0xa0000, 0x100000)),
    ]:
        fmt = '<32sI' + 'Q' * len(old)
        key = struct.pack(fmt, name.encode(), 8 * len(old), *old)
        require(tree.count(key) == 1, 'unexpected board ADT ' + name)
        tree = tree.replace(key, struct.pack(fmt, name.encode(), 8 * len(new), *new))
    return tree


def prepare(usb, work):
    from kc_image import Image
    meta = json.loads((usb/'build.json').read_text())
    base = usb/'EFI/UniXNU'
    entry = tomllib.loads((base/'unixnu.toml').read_text())['entry'][1]
    require(meta.get('md0_probe') is True and entry['initrd'] == MD0_PATH and
            entry['args'].split() == MD0_ARGS + BOARD['payload']['kernel_args'] and
            entry['path'] == 'Payloads/kernel.macho', 'expected --md0-probe package')
    disk = (base/MD0_PATH).read_bytes()
    require(disk == bytes(MD0_SIZE), 'expected a blank md0')
    data = (base/entry['path']).read_bytes()
    require(hashlib.sha256(data).hexdigest() == meta['sha256'] and
            STORAGE.union(ROOTS) <= set(meta['members']), 'wrong md0 collection')
    info = check_collection(data, meta['members'])
    kc = Image(data)
    kernel = Image(data, kc.entries[KERNEL][1])
    tree = (base/'Payloads/kernel.macho.adt').read_bytes()
    args_pa = align(PA + info['span'])
    tree_pa = args_pa + PAGE
    disk_pa = align(tree_pa + len(tree))
    top = disk_pa + len(disk)
    require(top <= PA + WINDOW, 'payload exceeds window')
    tree = handoff(tree, disk_pa)
    args = struct.pack('<II4Q6QIIQI', 0x20002, 0, kc.base, PA, WINDOW, top,
                       0xc6200000, 1, 7680, 1920, 1080, 32, 0, 0,
                       kc.base + tree_pa - PA, len(tree)) + entry['args'].encode() + b'\0'
    args = args.ljust(1136, b'\0') + struct.pack('<QQ', 0, WINDOW)
    with (work/'img').open('wb') as f:
        for seg in kc.segments:
            if seg['filesize']:
                f.seek(seg['va'] - kc.base)
                f.write(data[seg['fileoff']:seg['fileoff'] + seg['filesize']])
        for addr, buf in [(args_pa, args), (tree_pa, tree), (disk_pa, disk)]:
            f.seek(addr - PA)
            f.write(buf)
    # Mask interrupts, load x0 = boot_args, branch to the physical entry via x1.
    (work/'start.bin').write_bytes(struct.pack('<4I2Q', 0xd5034fdf, 0x58000060, 0x58000081,
                                               0xd61f0020, args_pa, PA + int(info['entry'], 16) - kc.base))
    return checkpoints(kernel.symbols(), kc)


def checkpoints(table, kc):
    symbols = {name: addr for addr, names in table.items() for name in names}
    watch = {symbols[n]: n for n in ('_panic', '_native_apfs_probe_checkpoint', '_IOFindBSDRoot',
                                     '_mdevadd', '_mdevlookup', '_vfs_mountroot', '_mdevopen', '_mdevstrategy')}
    # Find return PCs of direct arm64 BL calls in this build, without hard-coded text offsets.
    for caller, callee in [('_IOFindBSDRoot', '_mdevlookup'),
                           ('_mdevstrategy', '_buf_flags'), ('_mdevstrategy', '_buf_biodone'),
                           ('_bsd_init', '_vfs_mountroot')]:
        start = symbols[caller]
        end = min(a for a in table if a > start)
        hits = []
        for pc, (op,) in zip(range(start, end, 4), struct.iter_unpack('<I', kc.read(start, end-start))):
            if op >> 26 == 0x25 and pc + 4 * ((op & 0x1ffffff) - (op & 0x2000000)) == symbols[callee]:
                hits.append(pc + 4)
        require(hits, f'no direct call to {callee} in {caller}')
        for pc in hits:
            watch[pc] = callee + ' returned'
    return watch


def verify(events):
    require(all(name != '_panic' for name, _ in events), 'kernel panic')
    it = iter(events)
    for stage in ('_native_apfs_probe_checkpoint', '_IOFindBSDRoot', '_mdevadd', '_mdevlookup',
                  '_mdevlookup returned',
                  '_vfs_mountroot', '_mdevopen', '_mdevstrategy', '_buf_flags returned',
                  '_buf_biodone returned', '_vfs_mountroot returned', '_IOFindBSDRoot'):
        x0 = next((value for name, value in it if name == stage), None)
        require(x0 is not None, 'missing ' + stage)
        if stage == '_mdevlookup':
            require(x0 == 0, 'expected md0')
        if stage == '_mdevlookup returned':
            require(x0 < 0x80000000, 'md0 not configured')
            device = x0
        if stage == '_mdevopen':
            require(x0 == device, 'opened a different device')
        if stage == '_buf_flags returned':
            require(x0 & 1, 'expected B_READ')
        if stage == '_vfs_mountroot returned':
            require(x0 == 19, f'expected ENODEV (19), got {x0}')


def run(work, watch):
    trace = work/'trace.log'
    cmd = ['qemu-system-aarch64', '-machine', 'virt,gic-version=3', '-cpu', 'max,cntfrq=19200000',
           '-icount', 'shift=0,align=off,sleep=off', '-accel', 'tcg', '-m', '4160', '-nodefaults',
           '-nic', 'none', '-display', 'none', '-serial', 'null', '-monitor', 'stdio',
           '-device', 'loader,file=start.bin,force-raw=on,addr=0x41000000,cpu-num=0',
           '-device', f'loader,file=img,force-raw=on,addr={PA:#x}', '-d', 'cpu', '-D', trace.name,
           '-dfilter', ','.join(f'{a:#x}+4' for a in watch)]

    def read():
        log = trace.read_text(errors='replace') if trace.exists() else ''
        return [(watch[int(a, 16)], int(x, 16)) for a, x in
                re.findall(r'PC=([\da-f]+) X00=([\da-f]{16})', log) if int(a, 16) in watch]

    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as vm:
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                time.sleep(0.25)
                require(vm.poll() is None, 'QEMU exited early')
                names = [name for name, _ in read()]
                if '_panic' in names or names.count('_IOFindBSDRoot') >= 2:
                    break
            # Keep stdin open until the Windows monitor has consumed the command.
            vm.stdin.write(b'stop\nquit\n')
            vm.stdin.flush()
            vm.wait(timeout=10)
            require(vm.returncode == 0, 'QEMU failed')
        finally:
            if vm.poll() is None:
                vm.kill()
    events = read()
    for name, value in events:
        print(f'{name} x0={value:#x}')
    verify(events)
    print('PASS  md0 read, ENODEV and root lookup retry (no mounted volume)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('usb', type=Path)
    parser.add_argument('--kit', type=Path, default=UP/'kits/XnuPrelink')
    opts = parser.parse_args()
    select_kit(opts.kit)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        run(path, prepare(opts.usb, path))
