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
STATIC_CACHE = '16bbff2f074a3c7e7e83389a39f7d0929b810a54a3931c5d5283f5055eee834d81ec6568e45c03655e7b44ea50d53738'
# Output of UniXNU bundle-ipsw-trust.py with just the above StaticTrustCache.
STATIC_SHA = 'e2bf2eefdb07257df40fea944201080a69503aa940f67713339555a3b605afe6'


def static_bundle(path):
    """Accept only the unchanged k114cap StaticTrustCache, never the v1 restore module."""
    data = path.read_bytes()
    require(hashlib.sha384(data).hexdigest() == STATIC_CACHE, 'wrong 26C5035r StaticTrustCache')
    # This exact trst IM4P has a 25-byte wrapper. DarwinBoot expects one offset per module.
    bundle = struct.pack('<II', 1, 8) + data[25:]
    require(hashlib.sha256(bundle).hexdigest() == STATIC_SHA, 'unexpected static bundle')
    return bundle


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


def check_signature(signature, code):
    """Verify contiguous 16 KiB code slots in the pinned primary CodeDirectory."""
    require(len(signature) >= 12, 'short embedded signature')
    magic, length, count = struct.unpack_from('>3I', signature)
    index_end = 12 + 8*count
    require(magic == 0xfade0cc0 and index_end <= length <= len(signature), 'unexpected embedded signature')
    primary = [off for slot, off in struct.iter_unpack('>II', signature[12:index_end]) if slot == 0]
    require(len(primary) == 1 and index_end <= primary[0] <= length-88, 'invalid primary CodeDirectory')
    offset = primary[0]
    tag, size, version, _, hashes, _, special, slots, limit, width, kind, _, shift = struct.unpack_from(
        '>9I4B', signature, offset)
    require(tag == 0xfade0c02 and version == 0x20400 and 88 <= size <= length-offset,
            'invalid CodeDirectory')
    directory = signature[offset:offset+size]
    require((width, kind, shift) == (32, 2, 14) and struct.unpack_from('>I', directory, 44)[0] == 0,
            'expected contiguous 16 KiB SHA-256 code slots')
    page = 1 << shift
    require(limit == len(code) > 0 and slots == (limit + page-1)//page and
            88 + special*width <= hashes and hashes + slots*width == size, 'invalid code slot layout')
    for i in range(slots):
        digest = hashlib.sha256(code[i*page:(i+1)*page]).digest()
        require(directory[hashes+i*width:hashes+(i+1)*width] == digest, f'code slot {i} digest mismatch')
    return (hashlib.sha256(directory).digest()[:20], kind), slots


def dependencies(data, entries):
    """Inspect both slices of a manifest-verified file. Never execute extracted code."""
    require(struct.unpack_from('>II', data) == (0xcafebabe, 2), 'expected FAT with two slices')
    names, pages = set(), 0
    for i, subtype in enumerate((0x80000002, 0x8000000c)):
        cpu, sub, start, size, _ = struct.unpack_from('>5I', data, 8+20*i)
        image = data[start:start+size]
        magic, arch, variant, _, count, length = struct.unpack_from('<6I', image)
        require(magic == 0xfeedfacf and cpu == arch == 0x100000c and
                sub == variant == subtype and len(image) == size, 'unexpected ARM64 slice')
        pos = 32
        checked = False
        for _ in range(count):
            cmd, n = struct.unpack_from('<II', image, pos)
            require(8 <= n <= 32+length-pos, 'invalid load command')
            if cmd == 0x1d:  # LC_CODE_SIGNATURE
                require(n == 16 and not checked, 'invalid or duplicate LC_CODE_SIGNATURE')
                off, size = struct.unpack_from('<II', image, pos+8)
                require(32+length <= off and off+size <= len(image), 'signature outside slice')
                key, slots = check_signature(image[off:off+size], image[:off])
                require(key in entries, f'unmatched CodeDirectory for {subtype:#x}')
                checked = True
                pages += slots
            elif (cmd & 0x7fffffff) in (12, 14, 24, 31, 32, 35):
                off, = struct.unpack_from('<I', image, pos+8)
                name = image[pos+off:pos+n].split(b'\0')[0].decode()
                if (cmd, name) != (0x80000018, '/usr/lib/libobjc-env.dylib'):
                    require(name.startswith('/'), 'unexpected install name')
                    names.add(name[1:])
            pos += n
        require(pos == 32+length and checked, f'missing CodeDirectory for {subtype:#x}')
    return names, pages


def audit_tree(root, expected, entries):
    """Read-only verification of an already extracted, manifest-pinned tree."""
    check_tree(root, expected)
    todo, seen = {'sbin/launchd'}, set()
    pages = 0
    while todo:
        name = todo.pop()
        require(name in expected, f'unlisted dependency: {name}')
        seen.add(name)
        names, checked = dependencies((root/name).read_bytes(), entries)
        todo.update(names - seen)
        pages += checked
    require(seen == set(expected), 'unused files in restore manifest')
    return len(seen), pages


def report_audit(count, pages):
    print(f'Checked {count} files, {2*count} CodeDirectory hashes and {pages} code slots (offline only)')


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
        count, pages = audit_tree(root, expected, entries)
        root.rename(output)
    report_audit(count, pages)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='original RestoreRamDisk IM4P or previously extracted tree')
    parser.add_argument('cache', type=Path, help='original RestoreTrustCache IM4P')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path, help='extract into a new directory')
    mode.add_argument('--audit-existing', action='store_true', help='read-only audit of an existing extracted tree')
    opts = parser.parse_args()
    if opts.audit_existing:
        require(opts.source.is_dir(), 'expected an extracted tree')
        report_audit(*audit_tree(opts.source, files(), cache_entries(opts.cache)))
    else:
        extract(opts.source, opts.cache, opts.output)
