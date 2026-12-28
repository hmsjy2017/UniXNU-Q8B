"""Build and verify an isolated QEMU-only md0 copy with the original syslogd job."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from apfs_probe import STATIC, check_image
from ci_usb import require, sha
from references import service_payload
from restore_probe import check_tree, files

BASE = '18c7611b13f77c410dc9ffd42f1ced637fecadacfadd0b870c96d3ce4e886ab1'
GUEST = {'init.cpio': 'bb343f4cde94607f9a3dddcd54e5a7435243b4f837a080b0148ed49acdf0c421',
         'vmlinuz': 'ed8f0dbdbefe3994093937f5ee934818ae902b88cb0b6bc423811c10d55b87b0'}
PROGRAM = 'usr/sbin/syslogd'
JOB = 'System/Library/LaunchDaemons/com.apple.syslogd.plist'
PAIR = {PROGRAM: 'fb59e21b0d06bcb7904f752563ad97f9a32d0b96d3e8ef2175fac82be89d0326',
        JOB: '4995f01037c1716fc335ba9942560b9b7df8e8cb2130110970e1e2d0ec8876b1'}

# The guest gets just a scratch image, no networking or other block devices.
INIT = b"""#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
trap 'poweroff -f' EXIT
set -eu
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
insmod /virtio_blk.ko
insmod /libcrc32c.ko
insmod /apfs.ko
sleep 1
mount -t apfs -o readwrite,rw /dev/vda /mnt
mkdir -p /mnt/usr/sbin /mnt/System/Library/LaunchDaemons
cp /daemon /mnt/usr/sbin/syslogd
cp /job /mnt/System/Library/LaunchDaemons/com.apple.syslogd.plist
chmod 755 /mnt/usr/sbin/syslogd
chmod 644 /mnt/System/Library/LaunchDaemons/com.apple.syslogd.plist
sync
umount /mnt
mount -t apfs -o ro /dev/vda /mnt
cd /mnt
sha256sum -c /checks
cd /
umount /mnt
echo Q8B_SYSLOGD_VERIFIED
"""


def overlay(payload):
    """Append a newc archive to the pinned beta.2 Linux initramfs."""
    require({k: hashlib.sha256(v).hexdigest() for k, v in payload.items()} == PAIR, 'wrong restore job')
    checks = ''.join(f'{h}  ./{p}\n' for p, h in (files() | PAIR).items()).encode()
    data = bytearray()
    for ino, (name, content) in enumerate([('service-init', INIT), ('daemon', payload[PROGRAM]),
                                           ('job', payload[JOB]), ('checks', checks), ('TRAILER!!!', b'')], 1):
        mode = 0o100755 if name == 'service-init' else 0o100644
        fields = (ino, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name)+1, 0)
        data.extend(('070701'+''.join(f'{x:08x}' for x in fields)+name+'\0').encode())
        data.extend(bytes(-len(data) % 4))
        data.extend(content)
        data.extend(bytes(-len(data) % 4))
    return data + bytes(-len(data) % 512)


def check_listing(listing, expected):
    seen = set()
    directories = {p.as_posix() for name in expected for p in Path(name).parents if p != Path('.')}
    directories.update(('dev', 'private', 'private/tmp', 'private/var'))
    for block in listing.strip().split('\n\n'):
        fields = dict(row.split(' = ', 1) for row in block.splitlines() if ' = ' in row)
        path = fields['Path'].replace('\\', '/')
        mode = fields['Mode']
        require(fields['User ID'] == fields['Group ID'] == '0' and not fields.get('Symbolic Link'),
                'unexpected owner or link '+path)
        if mode.startswith('d'):
            require(path in directories and mode == 'drwxr-xr-x', 'unexpected directory or mode '+path)
            directories.remove(path)
            continue
        require(path in expected and path not in seen and fields['Links'] == '1' and
                mode == ('-rw-r--r--' if path == JOB else '-rwxr-xr-x'), 'unexpected file or mode '+path)
        seen.add(path)
    require(seen == set(expected) and not directories, 'incomplete service image')


def verified_bytes(image):
    """Validate a private snapshot and return the exact bytes checked."""
    require(image.is_file() and image.stat().st_size == STATIC.size, 'expected 128 MiB service image')
    expected = files() | PAIR
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp)/'service.apfs'
        data = image.read_bytes()
        require(len(data) == STATIC.size and struct.unpack_from('<4sIQ', data, 32) ==
                (b'NXSB', 4096, STATIC.size//4096), 'bad APFS container geometry')
        snapshot.write_bytes(data)
        listing = subprocess.check_output(['7z', 'l', '-ba', '-slt', snapshot], text=True, timeout=60)
        check_listing(listing, expected)
        root = Path(tmp)/'tree'
        subprocess.run(['7z', 'x', '-y', '-o'+str(root), snapshot], check=True,
                       stdout=subprocess.DEVNULL, timeout=60)
        check_tree(root, expected)
    return data


def build(source, guest, restore, output, checker):
    require(not output.exists(), 'choose a new service image path')
    require(source.is_file() and sha(source) == BASE, 'expected original beta.5 APFS image')
    check_image(source, STATIC)
    report, payload = service_payload(restore)
    require(not report['missing_dependencies'], 'missing direct dependencies')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        disk = work/'test.apfs'
        shutil.copyfile(source, disk)
        require(sha(disk) == BASE, 'wrong disk copy')
        for name, digest in GUEST.items():
            shutil.copyfile(guest/name, work/name)
            require(sha(work/name) == digest, 'wrong Linux guest '+name)
        with (work/'init.cpio').open('ab') as stream:
            stream.write(overlay(payload))
        cmd = ['qemu-system-x86_64', '-m', '512', '-accel', 'tcg', '-cpu', 'max', '-nodefaults',
               '-display', 'none', '-serial', 'stdio', '-nic', 'none', '-no-reboot', '-kernel', 'vmlinuz',
               '-initrd', 'init.cpio', '-drive', 'file=test.apfs,if=virtio,format=raw',
               '-append', 'console=ttyS0 panic=1 quiet rdinit=/service-init']
        log = subprocess.check_output(cmd, cwd=work, timeout=90, stderr=subprocess.STDOUT)
        require(b'Q8B_SYSLOGD_VERIFIED' in log.splitlines() and log.count(b': OK') == len(files())+2,
                'guest verification failed: '+log[-512:].decode(errors='replace'))
        prefix = ['wsl.exe', '-d', 'Debian', '--exec'] if sys.platform == 'win32' else []
        exe = str(checker.resolve()) if checker else 'apfsck'
        if prefix and checker:
            exe = subprocess.check_output(prefix+['wslpath', '-a', '-u', exe], text=True).strip()
        subprocess.run([*prefix, exe, disk.name], cwd=work, timeout=90, check=True)
        data = verified_bytes(disk)
        with output.open('xb') as stream:
            stream.write(data)
    return dict(files=len(files())+2, sha256=hashlib.sha256(data).hexdigest(), source_sha256=BASE,
                service=report, image=str(output))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT/'out/v09/beta5/usb/EFI/UniXNU'/STATIC.path)
    parser.add_argument('--guest', type=Path, default=ROOT/'out/v09/beta2')
    parser.add_argument('--restore', type=Path, default=ROOT/'out/v09/beta4/ipsw/26C5035r')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--apfsck', dest='checker', type=Path)
    print(json.dumps(build(**vars(parser.parse_args())), indent=2))
