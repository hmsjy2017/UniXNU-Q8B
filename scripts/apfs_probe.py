"""Stage an APFS root, file read or Mach-O probe with the existing Q8B md0 collection."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

from ci_usb import BOARD, MD0_ARGS, MD0_PATH, MD0_SIZE, ROOT, require, sha
from report import root_policy
from restore_probe import MANIFEST_SHA, STATIC_SHA, check_apfs, static_bundle

APFS_SIZE = 64 << 20
MARKER = b'Q8B APFS lookup probe v0.9.0-beta.2 - plain text, no executable code\n'
MACHO_MARKER = b'Q8B Mach-O probe v0.9.0-beta.3\0'


class Probe(NamedTuple):
    version: str
    path: str
    title: str
    entry: str
    readme: str
    size: int = APFS_SIZE


EMPTY = Probe('0.9.0-beta.1', 'Payloads/empty-md0.apfs', 'APFS md0',
              'XNU CPU0 - empty APFS (no launchd)', 'APFS.txt')
LOOKUP = Probe('0.9.0-beta.2', 'Payloads/lookup-md0.apfs', 'APFS lookup',
               'XNU CPU0 - APFS text file (errno 8)', 'APFS-lookup.txt')
MACHO = Probe('0.9.0-beta.3', 'Payloads/macho-md0.apfs', 'Mach-O probe',
              'XNU CPU0 - dyld lookup (no dyld)', 'APFS-macho.txt')
RESTORE = Probe('0.9.0-beta.4', 'Payloads/restore-md0.apfs', 'launchd + dyld',
                'XNU CPU0 - PID 1 policy test', 'APFS-restore.txt', 128 << 20)
STATIC = Probe('0.9.0-beta.5', RESTORE.path, 'dyld EL0', 'XNU CPU0 - static cache + dyld',
               'APFS-static.txt', RESTORE.size)


IMAGE4 = Probe('0.9.0-beta.6', RESTORE.path, 'Image4 probe',
               'XNU CPU0 - Image4 (panic expected)', 'APFS-image4.txt', RESTORE.size)
IMAGE4_KERNEL = '98cfb85f6d65a62c35f3d8caf015f9dad32f6e32fdee25511ddf02c25eba71d7'
IMAGE4_DISK = '18c7611b13f77c410dc9ffd42f1ced637fecadacfadd0b870c96d3ce4e886ab1'


def check_board_input(info, kernel_digest, disk_digest):
    from prelink import PROVIDER_BUILD, PROVIDER_ARCHIVES
    require(info.get('provider') == 'software' and info.get('image4_service') is True
            and info.get('revision') == PROVIDER_BUILD and info.get('page_size') == 16384
            and info.get('input_zip_sha256') == PROVIDER_ARCHIVES['software']
            and kernel_digest == info.get('sha256') == IMAGE4_KERNEL and disk_digest == IMAGE4_DISK,
            'expected pinned software-service collection and original 60-file disk')


def add_static_slot(tree):
    """Preserve the existing seed and board data. Extend only the known md0 memory-map node."""
    node = struct.pack('<II32sI12s32sI16s', 2, 0, b'name', 11, b'memory-map', b'RAMDisk', 16, bytes(16))
    slot = struct.pack('<32sI16s', b'TrustCache', 16, bytes(16))
    require(tree.count(node) == 1 and slot[:36] not in tree, 'expected only the blank RAMDisk placeholder')
    return tree.replace(node, struct.pack('<I', 3) + node[4:] + slot)


def check_image(path, probe):
    with path.open('rb') as f:
        header = f.read(48)
    require(path.stat().st_size == probe.size and len(header) == 48 and
            struct.unpack_from('<4sIQ', header, 32) == (b'NXSB', 4096, probe.size // 4096),
            'unexpected APFS container geometry')
    if probe in (RESTORE, STATIC, IMAGE4):
        check_apfs(path)
        return
    # Catch swapped test images. Only a boot trace verifies the actual pathname.
    data = path.read_bytes()
    require((MARKER in data) == (probe == LOOKUP) and
            (MACHO_MARKER in data) == (probe == MACHO), 'APFS probe marker mismatch')
    if probe == MACHO:
        # ARM64 MH_EXECUTE and the LC_LOAD_DYLINKER command emitted for tests/probe.c.
        require(struct.pack('<4I', 0xfeedfacf, 0x100000c, 0, 2) in data and
                struct.pack('<3I', 0xe, 32, 12) + b'/usr/lib/dyld\0' in data,
                'missing ARM64 Mach-O probe or dyld command')


def menu_for_apfs(menu, revision, probe):
    cfg = tomllib.loads(menu)
    entry = cfg['entry'][1]
    require(cfg['boot']['default'] == 'probe' and cfg['boot']['timeout'] == -1 and
            entry['type'] == 'xnu' and entry['confirm'] and entry['path'] == 'Payloads/kernel.macho'
            and entry['initrd'] == MD0_PATH and entry['args'].split() == MD0_ARGS + BOARD['payload']['kernel_args'],
            'expected confirmed blank md0 entry')
    for section, key, value in [(cfg['ui'], 'title', f'Q8B v{probe.version} | {probe.title} | {revision[:7]}'),
                                (entry, 'title', probe.entry),
                                (entry, 'initrd', probe.path)]:
        menu = menu.replace(f'{key} = "{section[key]}"', f'{key} = "{value}"')
        section[key] = value
    require(tomllib.loads(menu) == cfg, 'unexpected menu template')
    return menu


def stage(source, dest, image, probe=EMPTY, *, static_cache=None):
    require((probe in (STATIC, IMAGE4)) == (static_cache is not None), 'static cache requires beta.5 or beta.6')
    require(not dest.exists(), 'choose a new output directory')
    require(not dest.resolve().is_relative_to(source.resolve()), 'output must be outside the source package')
    check_image(image, probe)
    info = json.loads((source/'build.json').read_text())
    require(info['mode'] == 'prelinked' and info.get('md0_probe') and info['ramdisk_bytes'] == MD0_SIZE
            and 'com.apple.filesystems.apfs' in info['members'], 'expected the blank md0 package')
    base = source/'EFI/UniXNU'
    require((base/MD0_PATH).read_bytes() == bytes(MD0_SIZE), 'expected a blank control')
    menu = menu_for_apfs((base/'unixnu.toml').read_text(), info['revision'], probe)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        tmp = Path(temp)/'usb'
        shutil.copytree(source, tmp)
        files = sorted(p for p in tmp.rglob('*') if p.is_file() and p != tmp/'SHA256SUMS')
        sums = [f'{sha(p)}  {p.relative_to(tmp).as_posix()}' for p in files]
        require(sorted(sums) == sorted((tmp/'SHA256SUMS').read_text().splitlines()), 'control checksum mismatch')
        target = tmp/'EFI/UniXNU'
        kernel = target/'Payloads/kernel.macho'
        require(sha(kernel) == info['sha256'] and b'Q8B v0.8 ' in kernel.read_bytes(), 'expected v0.8 kernel')
        tree = target/'Payloads/kernel.macho.adt'
        if probe == IMAGE4:
            check_board_input(info, info['sha256'], sha(image))
        tree.write_bytes(root_policy(tree.read_bytes(), archived=probe != IMAGE4))
        (target/MD0_PATH).unlink()
        shutil.copyfile(image, target/probe.path)
        (target/'unixnu.toml').write_text(menu, newline='\n')
        if probe in (RESTORE, STATIC, IMAGE4):
            require(info['profile'] == 'macos-27.3-26C5035r', 'wrong restore profile')
            cache = target/'Payloads/kernel.macho.trustcache'
            require(not cache.exists(), 'unexpected trust cache')
            info.update(restore_manifest_sha256=MANIFEST_SHA, restore_trust_cache_loaded=False)
            if probe in (STATIC, IMAGE4):
                cache.write_bytes(static_bundle(static_cache))
                tree.write_bytes(add_static_slot(tree.read_bytes()))
                if probe == IMAGE4:
                    from md0_identity import bind
                    bound, info['md0_volume_uuid'] = bind(tree.read_bytes(), (target/probe.path).read_bytes())
                    tree.write_bytes(bound)
                info.update(static_trust_cache_sha256=STATIC_SHA)
        info.update(adt_sha256=sha(tree), lp_sip1=0,
                    package_version=probe.version, kernel_version='0.8', ramdisk_bytes=probe.size,
                    ramdisk_sha256=sha(target/probe.path), ramdisk_filesystem='apfs',
                    boot_verified=False, root_volume=True, userspace=False)
        (tmp/'build.json').write_text(json.dumps(info, indent=2)+'\n', newline='\n')
        shutil.copyfile(ROOT/'ci'/probe.readme, tmp/'README.txt')
        files = sorted(p for p in tmp.rglob('*') if p.is_file() and p != tmp/'SHA256SUMS')
        (tmp/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(tmp).as_posix()}\n'
                                              for p in files), newline='\n')
        tmp.rename(dest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='trusted v0.8 --md0-probe directory')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--tools', type=Path, help='directory containing mkapfs and apfsck')
    images = parser.add_mutually_exclusive_group()
    images.add_argument('--lookup-image', type=Path, help='trusted 64 MiB APFS image with the beta.2 text marker')
    images.add_argument('--macho-image', type=Path, help='trusted 64 MiB APFS image with the beta.3 Mach-O probe')
    images.add_argument('--restore-image', type=Path, help='local 128 MiB APFS with the 26C5035r subset')
    parser.add_argument('--static-cache', type=Path, help='beta.5 only, original 26C5035r StaticTrustCache IM4P')
    opts = parser.parse_args()
    if opts.static_cache and not opts.restore_image:
        parser.error('--static-cache requires --restore-image')
    dest = opts.output.resolve()
    require(not dest.exists() and not dest.is_relative_to(opts.source.resolve()),
            'choose a new output directory outside the source package')
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as work:
        image = Path(work)/'probe.apfs'
        choices = [(RESTORE, opts.restore_image), (MACHO, opts.macho_image), (LOOKUP, opts.lookup_image)]
        probe, source_image = next(((p, f) for p, f in choices if f), (EMPTY, None))
        tools = [('apfsck', [])]
        if source_image:
            require(source_image.is_file() and source_image.stat().st_size == probe.size,
                    f'expected a {probe.size >> 20} MiB APFS image file')
            shutil.copyfile(source_image, image)
        else:
            with image.open('xb') as f:
                f.truncate(APFS_SIZE)
            tools.insert(0, ('mkapfs', ['-L', 'Q8BProbe']))
        prefix = ['wsl.exe', '-d', 'Debian', '--exec'] if sys.platform == 'win32' else []
        for tool, args in tools:
            exe = tool
            if opts.tools:
                exe = str((opts.tools/tool).resolve())
                if prefix:
                    exe = subprocess.check_output(prefix + ['wslpath', '-a', '-u', exe], text=True).strip()
            subprocess.run([*prefix, exe, *args, image.name], cwd=work, check=True)
        if opts.static_cache:
            probe = STATIC
        stage(opts.source, dest, image, probe, static_cache=opts.static_cache)
    print('Staged', probe.version, probe.title, dest)
