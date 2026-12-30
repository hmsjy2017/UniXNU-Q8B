"""Validate the two MH_FILESET build stages against Q8B's DarwinBoot loader."""
import hashlib
import hmac
import struct
from ci_usb import require

CHAINED, MEMBER, SPLIT = 0x80000034, 0x80000035, 0x1e
KERNEL = 'com.apple.kernel'
AMFI = 'com.apple.driver.AppleMobileFileIntegrity'
ROOTS = ('com.apple.security.AppleImage4', AMFI, 'com.apple.kec.corecrypto',
         # Real OS volume files (/sbin/launchd etc.) are decmpfs compressed; without
         # these original kexts in the prelinked closure vnode_getattr/read returns
         # ENOTSUP (KTRIAGE_DECMPFS_COMPRESSOR_NOT_REGISTERED).
         'com.apple.AppleFSCompression.AppleFSCompressionTypeZlib',
         'com.apple.AppleFSCompression.AppleFSCompressionTypeDataless',
         'com.apple.kec.Compression')
BASE = 0xfffffff007004000


def header(data, at, kind):
    require(0 <= at <= len(data) - 32 and at % 8 == 0, 'invalid header')
    magic, cpu, subtype, filetype, count, size, flags = struct.unpack_from('<7I', data, at)
    require((magic, cpu, subtype & 0xffffff, filetype) == (0xfeedfacf, 0x100000c, 2, kind),
            'wrong arm64e Mach-O type')
    require(not at or flags & 0x80000000, 'kernel lacks MH_DYLIB_IN_CACHE')
    pos, end = at + 32, at + 32 + size
    require(end <= len(data) and count <= size // 8, 'invalid command region')
    segments, members, blobs, entry = [], {}, {}, None
    for _ in range(count):
        require(pos + 8 <= end, 'truncated command')
        cmd, n = struct.unpack_from('<II', data, pos)
        require(n >= 8 and n % 8 == 0 and pos + n <= end, 'invalid command size')
        if cmd == 0x19:
            require(n >= 72 and len(segments) < 64, 'invalid segment command')
            va, span, off, used, _, prot, sections = struct.unpack_from('<4Q3I', data, pos + 24)
            require(sections <= (n - 72) // 80, 'invalid section count')
            if span:
                require(used <= span and off + used <= len(data) and va + span < 1 << 64,
                        'bad segment range')
                segments.append((va, span, off, used, prot))
        elif cmd == 5:
            require(entry is None and n == 288 and struct.unpack_from('<II', data, pos+8) == (6, 68),
                    'invalid thread command')
            entry, = struct.unpack_from('<Q', data, pos + 272)
        elif cmd in (CHAINED, SPLIT):
            require(n == 16 and cmd not in blobs, 'invalid linkedit command')
            off, used = struct.unpack_from('<II', data, pos + 8)
            require(used and end <= off <= len(data) - used, 'invalid linkedit range')
            blobs[cmd] = (off, used)
        elif cmd == MEMBER:
            require(kind == 12 and n >= 40, 'invalid fileset entry')
            va, off, start = struct.unpack_from('<QQI', data, pos + 8)
            require(32 <= start < n and off % 8 == 0, 'invalid member offset')
            name, sep, _ = data[pos+start:pos+n].partition(b'\0')
            name = name.decode('ascii')
            require(name and sep and name not in members, 'invalid or duplicate member')
            members[name] = (va, off)
        pos += n
    require(pos == end and segments and entry is not None and entry % 4 == 0, 'invalid entry')
    segments.sort()
    require(all(a[0] + a[1] <= b[0] for a, b in zip(segments, segments[1:])), 'overlapping segments')
    require(any(va <= entry < va + used and prot & 4 for va, _, _, used, prot in segments),
            'entry outside executable data')
    base = segments[0][0]
    span = segments[-1][0] + segments[-1][1] - base
    require(base % (4096 if at else 16384) == 0 and span <= 254 << 20, 'DarwinBoot window exceeded')
    if not at:
        require(base == BASE and segments[0][2] == 0 and segments[0][3] >= end, 'wrong base')
        require(CHAINED in blobs and blobs[CHAINED][1] >= 28, 'missing chained fixups')
    return entry, segments, members, blobs, subtype


def check_input(data):
    require(32 <= len(data) <= 256 << 20, 'invalid native size')
    _, _, _, blobs, _ = header(data, 0, 2)
    require(SPLIT in blobs and data[blobs[SPLIT][0]] == 0x7f, 'missing split-segment v2 data')
    require(b'_unixnu_kernel_stack_shift\0' in data, 'missing stack alignment symbol')


def reserve_native_digest(data):
    """Append a section descriptor in unused header space of the unsigned CI input.

    Prelinked builds get corecrypto from a kext. XnuPrelink also needs a
    separate kernel digest slot. Keep all existing section ordinals intact.
    """
    check_input(data)
    end = 32 + struct.unpack_from('<I', data, 20)[0]
    pos, link, first = 32, None, None
    while pos < end:
        cmd, length = struct.unpack_from('<II', data, pos)
        require(cmd != 0x1d, 'refusing to modify a signed input')
        if cmd == 0x19:
            name, va, _, off, used, maximum, prot, count = struct.unpack_from('<16s4Q3I', data, pos+8)
            require(length == 72 + 80*count and not (link and count), 'unexpected section order')
            if name.rstrip(b'\0') == b'__LINKINFO':
                require(link is None and (maximum, prot, count) == (1, 1, 1),
                        'unexpected read-only link information')
            for index in range(count):
                sect, owner, addr, size, fileoff = struct.unpack_from('<16s16sQQI', data, pos+72+80*index)
                require(owner == name and sect.rstrip(b'\0') != b'__fips_hmacs', 'unexpected native section')
                if name.rstrip(b'\0') == b'__TEXT':
                    require(off == 0 and addr == va + fileoff and fileoff+size <= used, 'unexpected text mapping')
                    first = fileoff if first is None else min(first, fileoff)
                elif name.rstrip(b'\0') == b'__LINKINFO':
                    require(sect.rstrip(b'\0') == b'__symbolsets' and addr == va and fileoff == off,
                            'unexpected symbol sets')
                    start = (addr + size + 31) & ~31
                    slot = off + start - va
                    require(off >= end+80 and slot+32 <= off+used and data[slot:slot+32] == bytes(32),
                            'no free kernel digest slot')
                    link = pos, start, slot
        pos += length
    require(link and first and end+80 <= first and data[end:end+80] == bytes(80),
            'missing link information or header padding')
    link, start, slot = link
    where = link + 152
    out = bytearray(data)
    out[where+80:end+80] = data[where:end]
    struct.pack_into('<I', out, 20, end-32+80)
    struct.pack_into('<I', out, link+4, 232)
    struct.pack_into('<I', out, link+64, 2)
    struct.pack_into('<16s16sQQ8I', out, where, b'__fips_hmacs', b'__LINKINFO',
                     start, 32, slot, 5, 0, 0, 0, 0, 0, 0)
    check_input(out)
    return bytes(out)


def check_digests(data, statistics):
    """Check both final __text regions against the emitted fields and report."""
    from kc_image import Image
    root = Image(data)
    crypto = 'com.apple.kec.corecrypto'
    for name, expected in ((KERNEL, statistics['corecrypto_hmac_sha256']),
                           (crypto, statistics['component_hmacs'][crypto])):
        sections = Image(data, root.entries[name][1]).sections
        code = [s for s in sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text']
        fields = [s for s in sections if s['name'] == '__fips_hmacs']
        require(len(code) == len(fields) == 1 and code[0]['size'] and fields[0]['size'] == 32,
                f'{name}: invalid integrity layout')
        digest = hmac.digest(b'\0', root.read(code[0]['va'], code[0]['size']), 'sha256')
        require(digest.hex() == expected and root.read(fields[0]['va'], 32) == digest,
                f'{name}: integrity mismatch')


def check_collection(data, expected):
    # Owner-root collections embed the full OS and SystemOS block-hash manifests
    # (about 136 MiB) in a dedicated root segment, so the assembled image can
    # legitimately exceed the previous 256 MiB cap.
    require(32 <= len(data) <= 512 << 20, 'invalid collection size')
    entry, parents, members, _, subtype = header(data, 0, 12)
    require(set(members) == set(expected) | {KERNEL}, 'wrong fileset membership')
    for va, off in members.values():
        require(any(0 <= off - start <= used - 32 and va == base + off - start
                    for base, _, start, used, _ in parents), 'unmapped member header')
    pc, children, _, _, sub = header(data, members[KERNEL][1], 2)
    require(pc == entry and sub == subtype and children[0][0] == members[KERNEL][0],
            'kernel entry, header or subtype mismatch')
    for va, size, off, used, prot in children:
        require(any(0 <= va - base <= length - size and not (prot & ~flags)
                    and (not used or (off == start + va - base and va - base + used <= backed))
                    for base, length, start, backed, flags in parents), 'unmapped kernel segment')
    return dict(entry=hex(entry), base=hex(BASE), span=parents[-1][0] + parents[-1][1] - BASE,
                segments=len(parents), members=sorted(members))


def check_record(record, data, native_sha, cache_sha, closure, initializer):
    require(record.get('inputs') == dict(entry=KERNEL, native_sha256=native_sha,
                                        kernelcache_sha256=cache_sha), 'wrong prelink inputs')
    require(record.get('format') == 'MH_FILESET' and record.get('page_size') == 16384
            and record.get('closure') == sorted(closure)
            and record.get('early_security_init') == {AMFI: initializer}, 'wrong prelink settings')
    require(record.get('mapping_complete') is True and record.get('candidate_written') is True
            and record.get('allow_missing') is False and record.get('missing') == {}
            and record.get('stubbed') == {} and record.get('stub_symbol') is None,
            'incomplete dependency mapping')
    require(record.get('candidate_bytes') == len(data) and
            record.get('candidate_sha256') == hashlib.sha256(data).hexdigest(), 'candidate mismatch')
