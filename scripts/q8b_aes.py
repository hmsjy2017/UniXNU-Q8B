"""Prepare and optionally compile an isolated Q8B SoftwareAES object. Never link it into a kernel."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from ci_usb import ROOT, UP, require, sha
from prelink import WORK

REV = 'f0a748968973a1eb865d431e358cf1be902dbb11'
SOURCE = '7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479'
HEADER = '2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7'
PREPARED = 'bc7c2207d4037388cbbdeadbe1ad4a56b7f196ad355fa8f43f93c3e343afd54e'
# SHA-256 of the 285 little-endian uint16 discriminators in the original
# mac17j 26C5035r IOAESAccelerator vtable, also checked against Q8B beta.5.
SLOTS = 285
DIVERSITY = '74f381c33f51aec05b898c4149f45043f975cfcf171c8ae818f56b8206e1bb47'


def prepare(source, dest):
    cpp, header = source/'NativeAES.cpp', source/'OriginalAESABI.h'
    require(sha(cpp) == SOURCE and sha(header) == HEADER, 'expected SoftwareAES ' + REV)
    code = cpp.read_text(encoding='utf-8')
    # Remove all identity hooks and key derivation from this private source copy.
    # Enforce selector zero for both queries and actual requests, including during POST.
    code = code[:code.index('// Optional board / AKS hooks')] + '}\n\n' + code[code.index('class NativeAES :'):]
    code = (code[:code.index('    const unsigned sel = selector')] +
            '    const bool supported = selector == 0U;\n' +
            code[code.index('    __atomic_fetch_add(&native_aes_key_queries'):])
    code = (code[:code.index('  const unsigned rawSel')] +
            '  if (key->selector != 0U || op > 5U) {\n' + code[code.index('    if (key->selector) {'):])
    code = code.replace('  gInKnownAnswerTest = true;\n', '').replace('  gInKnownAnswerTest = false;\n', '')
    require(hashlib.sha256(code.encode()).hexdigest() == PREPARED, 'unexpected prepared driver')
    require(not any(x in code for x in ('derivedDeviceKey', 'localHardwareSelectorsEnabled', 'gInKnownAnswerTest',
                                        'unique-chip-id', 'native_aks_', '0x7fffffffU')), 'unexpected key handling')
    require(code.index('key.selector = 2001;') < code.index('knownAnswerTest(this)') <
            code.index('if (native_aes_kat_status != 1) return false;') < code.index('registerService();'),
            'missing self-test or registration guard')
    dest.mkdir(parents=True, exist_ok=False)
    (dest/header.name).write_bytes(header.read_bytes())
    (dest/cpp.name).write_bytes(code.encode())


def compile_command(recipe, tree, work):
    """Reuse the generated IOKit command without overwriting XNU build products."""
    args = recipe['arguments']
    require(args.count(recipe['file']) == args.count('-o') == 1 and '-c' in args and
            Path(recipe['file']).name == 'IOPlatformExpert.cpp',
            'unexpected IOPlatformExpert compile recipe')
    cmd = []
    it = iter(args)
    for arg in it:
        if arg == recipe['file']:
            cmd.append(str(work/'NativeAES.cpp'))
        elif arg in ('-o', '-MF', '-MT', '-MJ', '-MQ'):
            next(it)
        elif arg == '-Xclang':
            option = next(it)
            if not option.startswith('-W'):
                cmd.extend([arg, option])
        elif not arg.startswith('-W') and arg not in ('-MD', '-MMD'):
            cmd.append(arg)
    return cmd + ['-o', str(work/'NativeAES.o'), '-DNATIVE_AES_DARWIN26=1',
                  '-I', str(tree/'.cache/xnu-work/osfmk'), '-Wall', '-Wextra', '-Werror',
                  '-Wno-unused-parameter', '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator',
                  '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion']


def check_slots(words):
    require(len(words) == SLOTS and all(word >> 48 == 0x8001 for word in words),
            'expected 285 address-diverse IA pointers')
    raw = b''.join(struct.pack('<H', word >> 32 & 0xffff) for word in words)
    require(hashlib.sha256(raw).hexdigest() == DIVERSITY, 'incompatible Darwin 26 dispatch metadata')


def check_object(data):
    """Inspect compiler output only. An ABI match does not validate linkage or registration."""
    magic, cpu, sub, kind, ncmd, size = struct.unpack_from('<6I', data)
    require((magic, cpu, sub & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1), 'expected arm64e MH_OBJECT')
    pos, end = 32, 32 + size
    sections, tables, targets = [], [], []
    require(end <= len(data), 'truncated commands')
    for _ in range(ncmd):
        cmd, length = struct.unpack_from('<II', data, pos)
        require(8 <= length <= end-pos and length % 8 == 0, 'bad command')
        if cmd == 0x19:
            require(length >= 72, 'truncated segment')
            n, = struct.unpack_from('<I', data, pos+64)
            require(length == 72+80*n, 'invalid section count')
            sections.extend(struct.unpack_from('<QQI4xII', data, pos+72+i*80+32) for i in range(n))
        elif cmd == 2:
            require(length == 24, 'bad symtab command')
            tables.append(struct.unpack_from('<4I', data, pos+8))
        elif cmd == 0x32:
            require(length >= 24, 'bad deployment command')
            targets.append(struct.unpack_from('<II', data, pos+8))
        pos += length
    require(pos == end and targets == [(2, 27 << 16)] and len(tables) == 1, 'expected iOS 27.0 kernel ABI')
    syms, count, strings, length = tables[0]
    require(syms+16*count <= len(data) and strings+length <= len(data), 'invalid symbol table')
    names = []
    vt = []
    for i in range(count):
        index, kind, sec, value = struct.unpack_from('<IBB2xQ', data, syms+i*16)
        name = data[strings+index:data.index(b'\0', strings+index, strings+length)]
        names.append(name)
        if name == b'__ZTV9NativeAES' and kind & 14 == 14:
            vt.append((sec, value))
    require(len(vt) == 1 and 1 <= vt[0][0] <= len(sections), 'missing NativeAES vtable')
    sec, va = vt[0]
    start, size, offset, reloc, total = sections[sec-1]
    first = va-start+16
    require(16 <= first <= size-SLOTS*8 and offset+size <= len(data) and reloc+8*total <= len(data),
            'invalid dispatch table extent')
    slots = {}
    for i in range(total):
        addr, flags = struct.unpack_from('<II', data, reloc+i*8)
        if first <= addr <= first+8*SLOTS:
            # ARM64_RELOC_AUTHENTICATED_POINTER, external, length 8, non-PC-relative.
            require(flags >> 24 == 0xbe and (flags & 0xffffff) < count and addr not in slots,
                    'invalid authenticated pointer relocation')
            slots[addr] = names[flags & 0xffffff]
    require(set(slots) == set(range(first, first+8*SLOTS, 8)), 'wrong NativeAES dispatch length')
    check_slots(struct.unpack_from(f'<{SLOTS}Q', data, offset+first))
    for prefix in (b'__ZN9NativeAES5start', b'__ZN9NativeAES14isKeySupported', b'__ZN9NativeAES10performAES'):
        require(sum(n.startswith(prefix) for n in slots.values()) == (2 if prefix.endswith(b'performAES') else 1),
                'missing provider override ' + prefix.decode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=UP/'drivers/SoftwareAES')
    parser.add_argument('--compile', action='store_true', help='use a completed Q8B prelink build tree')
    args = parser.parse_args()
    folder = ROOT/'out/aes-object'
    folder.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        work = Path(tmp)/'provider'
        prepare(args.source, work)
        report = dict(revision=REV, source_sha256=sha(work/'NativeAES.cpp'), compiled=False, linked=False)
        if args.compile:
            tree = WORK/'tree'
            path = tree/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
            recipe = json.loads(path.read_text().strip().rstrip(','))
            subprocess.run(compile_command(recipe, tree, work), cwd=recipe['directory'], check=True)
            obj = work/'NativeAES.o'
            check_object(obj.read_bytes())
            report.update(compiled=True, object_sha256=sha(obj), slots=SLOTS)
            folder.mkdir(exist_ok=True)
            obj.replace(folder/obj.name)
            (folder/'report.json').write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report))


if __name__ == '__main__':
    main()
