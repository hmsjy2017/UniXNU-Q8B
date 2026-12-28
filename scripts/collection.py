"""Validate the two MH_FILESET build stages against Q8B's DarwinBoot loader."""
import hashlib
import struct
from ci_usb import require

CHAINED, MEMBER, SPLIT = 0x80000034, 0x80000035, 0x1e
KERNEL = 'com.apple.kernel'
AMFI = 'com.apple.driver.AppleMobileFileIntegrity'
ROOTS = ('com.apple.security.AppleImage4', AMFI, 'com.apple.kec.corecrypto')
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


def check_collection(data, expected):
    require(32 <= len(data) <= 256 << 20, 'invalid collection size')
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
