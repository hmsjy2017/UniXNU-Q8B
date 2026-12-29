"""Prepare, compile and audit Q8B SoftwareAES objects for the 26C5035r family."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from ci_usb import ROOT, UP, require, sha
from prelink import WORK
from collection import BASE

REV = 'f0a748968973a1eb865d431e358cf1be902dbb11'
SOURCE = '7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479'
HEADER = '2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7'
# Current rule: the prepared normal variant is the complete, unmodified upstream
# source at the pinned revision.  No identity hooks or selector branches are
# removed.  Its digest therefore equals SOURCE.
PREPARED = SOURCE
# SHA-256 of the 285 little-endian uint16 discriminators in the original
# mac17j 26C5035r IOAESAccelerator vtable, also checked against Q8B beta.5.
SLOTS = 285
DIVERSITY = '74f381c33f51aec05b898c4149f45043f975cfcf171c8ae818f56b8206e1bb47'
# The isolated negative control changes only the first known-answer byte of the
# complete upstream source (0x76 -> 0x77) to force the existing KAT to fail.
BAD_KAT = '85addf1778c411c6ee6c4fc68538b085da87cebe920e860f0731541891d227ca'
FAMILY = 'com.apple.iokit.IOCryptoAcceleratorFamily'
META = '__ZN16IOAESAccelerator10gMetaClassE'
OFFSETS = Path(__file__).with_name('q8b_aes_offsets.json')


def bindings(base=BASE):
    require(sha(OFFSETS) == '203182891256de9c9f9e06b6d8ac97ff4baa18663ae5cadd1299995f8991f38e',
            'unexpected Q8B 26C5035r family offsets')
    return {name: base+int(offset, 16) for name, offset in json.loads(OFFSETS.read_bytes()).items()}


def check_family(kc):
    from kc_image import Image
    family = Image(kc.data, kc.entries[FAMILY][1])
    targets = bindings(kc.base)
    names = family.symbols()
    for name, address in targets.items():
        segment = '__DATA' if name == META else '__TEXT_EXEC'
        require(name in names.get(address, ()) and any(
            s['name'] == segment and s['va'] <= address < s['va']+s['size'] for s in family.segments),
            'unexpected family target ' + name)
    table = kc.base+0x157c948
    require('__ZTV16IOAESAccelerator' in names[table], 'wrong parent vtable')
    fixups = kc.fixups()
    slots = [fixups[table+16+8*i] for i in range(SLOTS)]
    require(all((auth, key, addr) == (1, 0, 1) for _, auth, key, _, addr in slots),
            'parent pointer authentication mismatch')
    check_slots([(0x8001 << 48) | (d << 32) for _, _, _, d, _ in slots])
    inherited = [names[a][0] for a, *_ in slots[277:]]
    require(len(set(inherited)) == 8 and set(inherited) <= targets.keys(), 'unexpected inherited slots')
    return inherited


def check_link(kc, branches):
    from kc_image import Image
    from collection import KERNEL
    require(kc.base == BASE, 'unexpected collection base')
    inherited = check_family(kc)
    kernel = Image(kc.data, kc.entries[KERNEL][1])
    symbols = {n: a for a, names in kernel.symbols().items() for n in names}
    methods = bindings()
    del methods[META]
    require(len(branches) == len(methods) and {b['symbol'] for b in branches} == methods.keys(),
            'missing family adapters')
    for b in branches:
        name = b['symbol']
        pc = int(b['source'], 16)
        bti, insn = struct.unpack('<II', kc.read(pc-4, 8))
        destination = pc + 4*((insn & 0x1ffffff) - (insn & 0x2000000))
        require(b['owner'] == FAMILY and int(b['target'], 16) == methods[name] == destination and
                pc == symbols[name]+4 and bti == 0xd503245f and insn >> 26 == 5,
                'invalid linked family branch ' + name)
    fixups = kc.fixups()
    table = symbols['__ZTV9NativeAES']+16
    parent = kc.base+0x157c948+16
    for i in range(SLOTS):
        slot = fixups[table+i*8]
        require(slot[1:] == fixups[parent+i*8][1:], f'linked authentication mismatch at {i}')
        if i >= 277:
            require(slot[0] == symbols[inherited[i-277]], f'inherited slot mismatch at {i}')
    # gMetaClass is N_ABS in the address object. ld writes its fixed collection
    # address literally, with no rebase, unlike the authenticated method slots.
    parent_field = symbols['__ZN9NativeAES10superClassE']
    require(parent_field not in fixups and kc.read(parent_field, 8) == struct.pack('<Q', bindings()[META]),
            'wrong absolute parent class')


def prepare(source, dest):
    cpp, header = source/'NativeAES.cpp', source/'OriginalAESABI.h'
    require(sha(cpp) == SOURCE and sha(header) == HEADER, 'expected SoftwareAES ' + REV)
    code = cpp.read_bytes()
    require(hashlib.sha256(code).hexdigest() == PREPARED, 'unexpected prepared driver')
    # Keep the complete upstream compatibility layer.  These checks only prove
    # the pinned bytes were not truncated; they do not rewrite them.
    for marker in (b'// Optional board / AKS hooks',
                   b'__attribute__((weak)) bool native_aks_state_enabled',
                   b'__attribute__((weak)) size_t native_aks_device_id',
                   b'__attribute__((weak)) int native_aes_local_hardware_selectors',
                   b'kNonceEntangleSelector = 0x8a4',
                   b'kFairPlayLocalKeySelector = 0x899',
                   b'kFairPlayStreamingKeySelector = 0x89c',
                   b'static bool derivedDeviceKey',
                   b'static bool deriveLocalHardwareKey',
                   b'static bool gInKnownAnswerTest',
                   b'if (gInKnownAnswerTest) return false;',
                   b'derivedDeviceKey(kNonceKeyLabel',
                   b'derivedDeviceKey(kFairPlayKeyLabel',
                   b'derivedDeviceKey(kFairPlayStreamingKeyLabel',
                   b'deriveLocalHardwareKey(sel, key->bits, &derived)',
                   b'gInKnownAnswerTest = true;',
                   b'gInKnownAnswerTest = false;',
                   b'if (native_aes_kat_status != 1) return false;',
                   b'registerService();'):
        require(marker in code, 'missing upstream compatibility feature ' + marker.decode())
    require(code.index(b'key.selector = 2001;') < code.index(b'knownAnswerTest(this)') <
            code.index(b'if (native_aes_kat_status != 1) return false;') < code.index(b'registerService();'),
            'missing self-test or registration guard')
    dest.mkdir(parents=True, exist_ok=False)
    (dest/header.name).write_bytes(header.read_bytes())
    (dest/cpp.name).write_bytes(code)


def compile_command(recipe, tree, work, stem='NativeAES'):
    """Reuse the generated IOKit command without overwriting XNU build products."""
    args = recipe['arguments']
    require(args.count(recipe['file']) == args.count('-o') == 1 and '-c' in args and
            Path(recipe['file']).name == 'IOPlatformExpert.cpp',
            'unexpected IOPlatformExpert compile recipe')
    cmd = []
    it = iter(args)
    for arg in it:
        if arg == recipe['file']:
            cmd.append(str(work/(stem+'.cpp')))
        elif arg in ('-o', '-MF', '-MT', '-MJ', '-MQ'):
            next(it)
        elif arg == '-Xclang':
            option = next(it)
            if not option.startswith('-W'):
                cmd.extend([arg, option])
        elif not arg.startswith('-W') and arg not in ('-MD', '-MMD'):
            cmd.append(arg)
    return cmd + ['-o', str(work/(stem+'.o')), '-DNATIVE_AES_DARWIN26=1',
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
    names, imports = [], set()
    vt = []
    for i in range(count):
        index, kind, sec, value = struct.unpack_from('<IBB2xQ', data, syms+i*16)
        name = data[strings+index:data.index(b'\0', strings+index, strings+length)]
        names.append(name)
        if kind & 0x0f == 1:
            imports.add(name.decode())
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
    return imports, [name.decode() for _, name in sorted(slots.items())]


def audit(data):
    imports, slots = check_object(data)
    family = {n for n in imports if '16IOAESAccelerator' in n or '19IOCryptoAccelerator' in n}
    require(family == bindings().keys(), 'unexpected family imports ' + str(family ^ bindings().keys()))
    overrides = [i for i, n in enumerate(slots) if n.startswith(('__ZN9NativeAES', '__ZNK9NativeAES'))]
    require(overrides == [0, 1, 7, 190, 215, 221, 272, 273, 274, 275, 276], 'wrong override positions')
    require(len(set(slots[277:])) == 8 and set(slots[277:]) <= family, 'wrong inherited methods')
    return imports, slots


def negative_source(code):
    require(hashlib.sha256(code).hexdigest() == PREPARED, 'wrong KAT input')
    changed = code.replace(b'0x76,0x49,0xab,0xac', b'0x77,0x49,0xab,0xac')
    require(hashlib.sha256(changed).hexdigest() == BAD_KAT, 'wrong KAT negative control')
    return changed


def prepare_variants(source, root):
    """Keep both pinned inputs available after linking the negative control."""
    software, negative = root/'software', root/'bad-kat'
    prepare(source, software)
    changed = negative_source((software/'NativeAES.cpp').read_bytes())
    negative.mkdir()
    (negative/'OriginalAESABI.h').write_bytes((software/'OriginalAESABI.h').read_bytes())
    (negative/'NativeAES.cpp').write_bytes(changed)
    return {'software': software, 'bad-kat': negative}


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
            imports, slots = audit(obj.read_bytes())
            report.update(compiled=True, object_sha256=sha(obj), slots=SLOTS,
                          imports=len(imports), inherited=slots[277:])
            folder.mkdir(exist_ok=True)
            obj.replace(folder/obj.name)
            (folder/'report.json').write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report))


if __name__ == '__main__':
    main()
