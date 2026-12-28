"""Extract and audit the pinned 26C5035r restore binaries for the local Q8B probe."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from ci_usb import ROOT, require, sha

MANIFEST = ROOT/'evidence/restore-26C5035r.sha256'
MANIFEST_SHA = '61ca52adfd2c8140935cccef92ee04df3828da6616e3f7016100bfa589144c95'
# BuildManifest.plist, k114cap. These hashes cover the original IM4P wrappers.
DISK = '32c2c0163d45cb465130c8cc629b621668e18f31fd7308c3c62b6d651231a521ca8295d280f85e90552068c9390ec13f'
CACHE = '29120565baa22f04d3b8bb7e3e0cf912bdceb3cd4ffef51f46b469556c23941de3372de0daeb0be478851ecabdc997bb'


def files():
    require(sha(MANIFEST) == MANIFEST_SHA, 'changed restore file manifest')
    return {name: digest for digest, name in
            (line.split('  ./') for line in MANIFEST.read_text().splitlines())}


def check_tree(root, expected):
    actual = {p.relative_to(root).as_posix(): sha(p) for p in root.rglob('*') if p.is_file()}
    require(actual == expected, 'restore file set or digest mismatch')


def check_apfs(image):
    """Check a trusted, locally produced volume, including executable permissions."""
    expected = files()
    listing = subprocess.check_output(['7z', 'l', '-slt', '-ba', image], text=True)
    names = []
    for block in listing.strip().split('\n\n'):
        fields = dict(line.split(' = ', 1) for line in block.splitlines() if ' = ' in line)
        mode = fields.get('Mode', '')
        if mode.startswith('d'):
            continue
        require(mode == '-rwxr-xr-x', 'expected regular 0755 restore files')
        names.append(fields['Path'].replace('\\', '/'))
    require(sorted(names) == sorted(expected), 'unexpected restore volume contents')
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(['7z', 'x', '-y', '-o'+tmp, image], stdout=subprocess.DEVNULL, check=True)
        check_tree(Path(tmp), expected)


def component(path, digest):
    with path.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha384').hexdigest() == digest,
                f'26C5035r BuildManifest digest mismatch: {path}')


def cache_entries(path):
    component(path, CACHE)
    # Exact pinned IM4P rtsc has a 23-byte wrapper and a v1 module. Read only.
    data = path.read_bytes()[23:]
    version, _, count = struct.unpack_from('<I16sI', data)
    require(version == 1 and len(data) == 24 + 22*count, 'unexpected RestoreTrustCache layout')
    return {(digest, kind) for digest, kind, _ in struct.iter_unpack('20sBB', data[24:])}


def cdhash(signature):
    magic, length, count = struct.unpack_from('>3I', signature)
    require(magic == 0xfade0cc0 and length <= len(signature), 'unexpected embedded signature')
    for slot, offset in struct.iter_unpack('>II', signature[12:12+8*count]):
        if slot == 0:
            tag, size = struct.unpack_from('>II', signature, offset)
            require(tag == 0xfade0c02 and 38 <= size <= length-offset, 'invalid CodeDirectory')
            directory = signature[offset:offset+size]
            require(directory[37] == 2, 'expected SHA-256 CodeDirectory')
            return hashlib.sha256(directory).digest()[:20], directory[37]
    raise ValueError('missing primary CodeDirectory')


def dependencies(data, entries):
    """Inspect both slices of a manifest-verified file. Never execute extracted code."""
    require(struct.unpack_from('>II', data) == (0xcafebabe, 2), 'expected FAT with two slices')
    for i, subtype in enumerate((0x80000002, 0x8000000c)):
        cpu, sub, start, size, _ = struct.unpack_from('>5I', data, 8+20*i)
        image = data[start:start+size]
        magic, arch, variant, _, count, length = struct.unpack_from('<6I', image)
        require(magic == 0xfeedfacf and cpu == arch == 0x100000c and
                sub == variant == subtype and len(image) == size, 'unexpected ARM64 slice')
        pos = 32
        hashes = []
        for _ in range(count):
            cmd, n = struct.unpack_from('<II', image, pos)
            require(8 <= n <= 32+length-pos, 'invalid load command')
            if cmd == 0x1d:  # LC_CODE_SIGNATURE
                off, size = struct.unpack_from('<II', image, pos+8)
                hashes.append(cdhash(image[off:off+size]))
            elif (cmd & 0x7fffffff) in (12, 14, 24, 31, 32, 35):
                off, = struct.unpack_from('<I', image, pos+8)
                name = image[pos+off:pos+n].split(b'\0')[0].decode()
                if (cmd, name) != (0x80000018, '/usr/lib/libobjc-env.dylib'):
                    require(name.startswith('/'), 'unexpected install name')
                    yield name[1:]
            pos += n
        require(pos == 32+length and len(hashes) == 1 and hashes[0] in entries,
                f'missing or unmatched CodeDirectory for {subtype:#x}')


def extract(disk, cache, output):
    require(not output.exists(), 'choose a new output directory')
    component(disk, DISK)
    entries = cache_entries(cache)
    expected = files()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp)/'payload'
        selection = Path(tmp)/'paths.txt'
        selection.write_text('\n'.join(expected)+'\n', encoding='ascii')
        subprocess.run(['7z', 'x', '-y', '-o'+str(root), disk, '@'+str(selection)], check=True)
        check_tree(root, expected)
        todo, seen = {'sbin/launchd'}, set()
        while todo:
            name = todo.pop()
            require(name in expected, f'unlisted dependency: {name}')
            seen.add(name)
            todo.update(set(dependencies((root/name).read_bytes(), entries)) - seen)
        require(seen == set(expected), 'unused files in restore manifest')
        root.rename(output)
    print(f'Checked {len(seen)} files and {2*len(seen)} CodeDirectory hashes (offline only)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('disk', type=Path, help='original RestoreRamDisk IM4P')
    parser.add_argument('cache', type=Path, help='original RestoreTrustCache IM4P')
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    extract(opts.disk, opts.cache, opts.output)
