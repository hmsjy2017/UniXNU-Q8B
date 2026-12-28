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
from apfs_probe import EMPTY, LOOKUP, MACHO, RESTORE, check_image
from restore_probe import MANIFEST_SHA
from ci_usb import BOARD, MD0_ARGS, MD0_PATH, MD0_SIZE, UP, require
from collection import KERNEL, ROOTS, check_collection
from prelink import STORAGE, select_kit

PA, WINDOW, PAGE = 0x101004000, 1 << 30, 16384
EXEC_PANIC = 'PID 1 exec panic'
KILL_PANIC = 'PID 1 SIGKILL panic'
PANICS = {'_panic', EXEC_PANIC, KILL_PANIC}


def align(n):
    return (n + PAGE - 1) & -PAGE


def handoff(tree, disk_pa, disk_size=MD0_SIZE):
    """Patch only the in-memory copy. Validate the board addresses before replacing them."""
    chosen = decode(tree)['chosen']
    require(chosen['memory-map'] == {'RAMDisk': bytes(16)} and
            chosen['ephemeral-storage'] == struct.pack('<I', 1) and
            chosen['kernel-ctrr-to-be-enabled'] == bytes(4), 'wrong md0 ADT')
    for name, old, new in [
        ('dram-base', (4 << 30,), (PA,)),
        ('dram-size', (12 << 30,), (WINDOW,)),
        ('RAMDisk', (0, 0), (disk_pa, disk_size)),
        ('ranges', (0, 0x17000000, 0x1000000), (0, 0x08000000, 0x1000000)),
        ('reg', (0xa00000, 0x10000, 0xa60000, 0x100000), (0, 0x10000, 0xa0000, 0x100000)),
    ]:
        fmt = '<32sI' + 'Q' * len(old)
        key = struct.pack(fmt, name.encode(), 8 * len(old), *old)
        require(tree.count(key) == 1, 'unexpected board ADT ' + name)
        tree = tree.replace(key, struct.pack(fmt, name.encode(), 8 * len(new), *new))
    return tree


def prepare(usb, work, probe=None):
    from kc_image import Image
    meta = json.loads((usb/'build.json').read_text())
    base = usb/'EFI/UniXNU'
    entry = tomllib.loads((base/'unixnu.toml').read_text())['entry'][1]
    disk_path = probe.path if probe else MD0_PATH
    require(meta.get('md0_probe') is True and entry['initrd'] == disk_path and
            entry['args'].split() == MD0_ARGS + BOARD['payload']['kernel_args'] and
            entry['path'] == 'Payloads/kernel.macho', 'expected --md0-probe package')
    if probe:
        require(meta['package_version'] == probe.version, 'wrong APFS probe version')
        if probe == RESTORE:
            require(meta.get('restore_manifest_sha256') == MANIFEST_SHA and
                    meta.get('restore_trust_cache_loaded') is False and
                    not (base/'Payloads/kernel.macho.trustcache').exists(), 'wrong restore control')
        check_image(base/disk_path, probe)
    disk = (base/disk_path).read_bytes()
    if probe:
        require(meta['ramdisk_filesystem'] == 'apfs' and meta['ramdisk_bytes'] == probe.size and
                hashlib.sha256(disk).hexdigest() == meta['ramdisk_sha256'], 'wrong APFS image')
    else:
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
    tree = handoff(tree, disk_pa, len(disk))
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
    return checkpoints(kernel.symbols(), kc, probe), kc


def checkpoints(table, kc, probe=None):
    symbols = {name: addr for addr, names in table.items() for name in names}
    watch = {symbols[n]: n for n in ('_panic', '_native_apfs_probe_checkpoint', '_IOFindBSDRoot',
                                     '_mdevadd', '_mdevlookup', '_vfs_mountroot', '_mdevopen', '_mdevstrategy')}
    # Find return PCs of direct arm64 BL calls in this build, without hard-coded text offsets.
    calls = [('_IOFindBSDRoot', '_mdevlookup'), ('_mdevstrategy', '_buf_flags'),
             ('_mdevstrategy', '_buf_biodone'), ('_bsd_init', '_vfs_mountroot')]
    if probe:
        for name in ('_IOSecureBSDRoot', '_bsd_utaskbootstrap', '_load_init_program_at_path'):
            watch[symbols[name]] = name
        calls.append(('_load_init_program', '_load_init_program_at_path'))
        calls.append(('_exec_activate_image', '_vn_rdwr'))
    if probe in (MACHO, RESTORE):
        for name in ('_load_machfile', '_load_dylinker', '_os_reason_create'):
            watch[symbols[name]] = name
        # get_macho_vnode is inlined in load_dylinker in the Q8B v0.8 collection.
        calls.extend([('_parse_machfile', '_load_code_signature'),
                      ('_load_dylinker', '_namei'), ('_parse_machfile', '_load_dylinker'),
                      ('_exec_mach_imgact', '_load_machfile'), ('_exec_mach_imgact', '_load_return_to_errno')])
    if probe == RESTORE:
        for name in ('_exec_resettextvp', '_process_signature', '_mac_proc_check_launch_constraints'):
            watch[symbols[name]] = name
        calls.extend([('_ubc_cs_blob_add', '_mac_vnode_check_signature'),
                      ('_load_code_signature', '_ubc_cs_blob_add')])
    for caller, callee in calls:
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


def verify(events, probe=None):
    panic = KILL_PANIC if probe in (MACHO, RESTORE) else EXEC_PANIC
    require([name for name, _ in events if name in PANICS] == ([panic] if probe else []),
            'unexpected or missing kernel panic')
    if probe:
        tail = ('_IOSecureBSDRoot', '_bsd_utaskbootstrap', '/sbin/launchd')
        require(sum(name == '_IOFindBSDRoot' for name, _ in events) == 1, 'unexpected root retry')
    else:
        tail = ('_IOFindBSDRoot',)
    it = iter(events)
    for stage in ('_native_apfs_probe_checkpoint', '_IOFindBSDRoot', '_mdevadd', '_mdevlookup',
                  '_mdevlookup returned',
                  '_vfs_mountroot', '_mdevopen', '_mdevstrategy', '_buf_flags returned',
                  '_buf_biodone returned', '_vfs_mountroot returned', *tail):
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
            require(x0 == (0 if probe else 19), f'unexpected mount result {x0}')
    if probe:
        # Ignore earlier init candidates. Bind the read and errno to this specific attempt.
        relevant = [(name, value) for name, value in it if name not in
                    ('_mdevstrategy', '_buf_flags returned', '_buf_biodone returned')]
        expected = [] if probe == EMPTY else [('_vn_rdwr returned', 0)]
        if probe == RESTORE:
            # Both signatures fail before the loader returns success. The policy
            # denial precedes the launch constraints hook in process_signature.
            rejected = [('_os_reason_create', (3, 1)), ('_mac_vnode_check_signature returned', 1),
                        ('_ubc_cs_blob_add returned', 1), ('_load_code_signature returned', 4)]
            expected.extend([('_load_machfile', None), *rejected, ('_load_dylinker', None),
                             ('_namei returned', 0), *rejected, ('_load_dylinker returned', 0),
                             ('_load_machfile returned', 0), ('_exec_resettextvp', None),
                             ('_process_signature', None), ('_os_reason_create', (9, 8))])
        elif probe == MACHO:
            # The ad hoc fixture records a signature failure before the dyld lookup.
            # LOAD_ENOENT (8) is a Mach loader result, distinct from BSD ENOEXEC (8).
            expected.extend([('_load_machfile', None), ('_os_reason_create', (3, 1)),
                             ('_load_code_signature returned', 4), ('_load_dylinker', None),
                             ('_namei returned', 2), ('_load_dylinker returned', 8),
                             ('_load_machfile returned', 8), ('_load_return_to_errno returned', 2),
                             # bsd/sys/reason.h: OS_REASON_EXEC, EXEC_EXIT_REASON_BAD_MACHO
                             ('_os_reason_create', (9, 1))])
        else:
            expected.append(('_load_init_program_at_path returned', 8 if probe == LOOKUP else 2))
        expected.append((panic, None))
        require(len(relevant) == len(expected) and all(
                name == want and (code is None or value == code)
                for (name, value), (want, code) in zip(relevant, expected)),
                f'unexpected launchd trace for {probe.version}: {relevant}')


def run(work, watch, kc, probe=None):
    trace = work/'trace.log'
    cmd = ['qemu-system-aarch64', '-machine', 'virt,gic-version=3', '-cpu', 'max,cntfrq=19200000',
           '-icount', 'shift=0,align=off,sleep=off', '-accel', 'tcg', '-m', '4160', '-nodefaults',
           '-nic', 'none', '-display', 'none', '-serial', 'null', '-monitor', 'stdio',
           '-device', 'loader,file=start.bin,force-raw=on,addr=0x41000000,cpu-num=0',
           '-device', f'loader,file=img,force-raw=on,addr={PA:#x}', '-d', 'cpu', '-D', trace.name,
           '-dfilter', ','.join(f'{a:#x}+4' for a in watch)]

    def read():
        log = trace.read_text(errors='replace') if trace.exists() else ''
        events = []
        pattern = r'PC=([\da-f]+) X00=([\da-f]{16}) X01=([\da-f]{16})\s+X02=([\da-f]{16})'
        for pc, x0, x1, x2 in re.findall(pattern, log):
            name = watch.get(int(pc, 16))
            if not name:
                continue
            value = int(x0, 16)
            if name == '_os_reason_create':
                value = (value, int(x1, 16))
            if probe and name == '_load_init_program_at_path' and kc.read(int(x2, 16), 14) == b'/sbin/launchd\0':
                name = '/sbin/launchd'
            if probe and name == '_panic':
                message = kc.read(value, 64)
                if message.startswith(b'Process 1 exec of %s failed, errno %d'):
                    name = EXEC_PANIC
                elif message.startswith(b'unexpected SIGKILL of %s %s with reason -- namespace'):
                    name = KILL_PANIC
            events.append((name, value))
        return events

    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as vm:
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                time.sleep(0.25)
                require(vm.poll() is None, 'QEMU exited early')
                names = [name for name, _ in read()]
                if PANICS.intersection(names) or names.count('_IOFindBSDRoot') >= 2:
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
        if name == '_os_reason_create':
            print(f'{name} namespace={value[0]} code={value[1]:#x}')
        else:
            print(f'{name} x0={value:#x}')
    verify(events, probe)
    if probe == RESTORE:
        print('PASS  launchd and dyld loaded, both signatures rejected, expected 9/0x8 and PID 1 SIGKILL panic')
    elif probe == MACHO:
        print('PASS  expected signature failure 3/0x1, dyld ENOENT, exec reason 9/0x1 and PID 1 SIGKILL panic')
    elif probe == LOOKUP:
        print('PASS  md0 mounted, /sbin/launchd read succeeded, ENOEXEC (8), expected PID 1 panic')
    elif probe == EMPTY:
        print('PASS  md0 mounted, /sbin/launchd returned ENOENT, expected PID 1 panic')
    else:
        print('PASS  md0 read, ENODEV and root lookup retry (no mounted volume)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('usb', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--apfs', dest='probe', action='store_const', const=EMPTY,
                       help='expect an empty APFS mount and missing launchd')
    modes.add_argument('--file-probe', dest='probe', action='store_const', const=LOOKUP,
                       help='expect an APFS text marker read and ENOEXEC')
    modes.add_argument('--macho-probe', dest='probe', action='store_const', const=MACHO,
                       help='expect a Mach-O load and failed dyld lookup')
    modes.add_argument('--restore-probe', dest='probe', action='store_const', const=RESTORE,
                       help='expect dyld lookup success and PID 1 security policy rejection')
    parser.add_argument('--kit', type=Path, default=UP/'kits/XnuPrelink')
    opts = parser.parse_args()
    select_kit(opts.kit)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        run(path, *prepare(opts.usb, path, opts.probe), probe=opts.probe)
