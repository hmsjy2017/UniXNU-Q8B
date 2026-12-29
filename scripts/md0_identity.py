"""Volume names for the pinned beta.6 Q8BRestore disk, not authorization."""
from hashlib import sha256
import struct
from uuid import UUID

from ci_usb import require
from report import decode, root_policy

PROFILE_UUID = '84581E99-85BE-4957-AC53-2947E887B3E4'
BLOCK = 4096


def checksum(block):
    a = b = 0
    mask = 0xffffffff
    for word, in struct.iter_unpack('<I', block[8:]):
        a += word
        b += a
    first = mask - (a+b) % mask
    return struct.pack('<II', first, mask - (first+a) % mask)


def single_volume(disk):
    """Only for a known single-volume fixture. Reject ambiguous or stale copies."""
    nx = disk[:BLOCK]
    require(len(nx) == BLOCK and len(disk) % BLOCK == 0 and nx[:8] == checksum(nx)
            and struct.unpack_from('<4sIQ', nx, 32) == (b'NXSB', BLOCK, len(disk)//BLOCK),
            'invalid Q8BRestore container')
    identities = set()
    versions = set()
    for offset in range(BLOCK, len(disk), BLOCK):
        if disk[offset+32:offset+36] != b'APSB':
            continue
        sb = disk[offset:offset+BLOCK]
        oid, xid, kind, subtype = struct.unpack_from('<QQII', sb, 8)
        uid = UUID(bytes=bytes(sb[240:256]))
        require(sb[:8] == checksum(sb) and kind == 13 and subtype == 0 and oid and xid and uid.int
                and sb[704:715] == b'Q8BRestore\0', 'invalid Q8BRestore superblock')
        identities.add((oid, str(uid).upper()))
        versions.add(xid)
    require(len(identities) == 1 and versions and max(versions) == struct.unpack_from('<Q', nx, 16)[0],
            'ambiguous or missing Q8BRestore volume')
    return identities.pop()[1]


def disk_uuid(disk):
    from apfs_probe import IMAGE4_DISK
    require(sha256(disk).hexdigest() == IMAGE4_DISK, 'unexpected md0 content')
    return single_volume(disk)


def fields(uuid):
    match = ('<dict><key>IOProviderClass</key><string>IOMedia</string>'
             '<key>IOPropertyMatch</key><dict><key>UUID</key><string>' + uuid + '</string></dict></dict>')
    return {key: value.encode('ascii')+b'\0' for key, value in
            [('boot-uuid', uuid), ('apfs-preboot-uuid', uuid), ('root-matching', match)]}


def inspect(tree, uuid):
    chosen = decode(root_policy(tree))['chosen']
    require('boot-manifest-hash' not in chosen and chosen['manifest-properties'] == {},
            'unexpected manifest in md0 diagnostic')
    for expected in (uuid, PROFILE_UUID):
        if all(chosen.get(k) == v for k, v in fields(expected).items()):
            return dict(md0_volume_uuid=uuid, adt_volume_uuid=expected, md0_uuid_matches=expected == uuid)
    raise ValueError('inconsistent md0 ADT selectors')


def audit(tree, disk, meta):
    identity = inspect(tree, disk_uuid(disk))
    expected = identity['md0_volume_uuid'] if identity['md0_uuid_matches'] else None
    require(meta.get('md0_volume_uuid') == expected, 'md0 volume metadata mismatch')
    return identity


def bind(tree, disk):
    """Keep the profile single-volume convention. Change just three ADT selectors."""
    uuid = disk_uuid(disk)
    require(not inspect(tree, uuid)['md0_uuid_matches'], 'expected unbound profile selectors')
    before = decode(tree)
    expected = fields(uuid)
    before['chosen'].update(expected)
    for name, value in fields(PROFILE_UUID).items():
        header = struct.pack('<32sI', name.encode('ascii'), len(value))
        require(tree.count(header+value) == 1, 'ambiguous md0 selector '+name)
        tree = tree.replace(header+value, header+expected[name])
    require(decode(root_policy(tree)) == before and inspect(tree, uuid)['md0_uuid_matches'],
            'unexpected md0 ADT changes')
    return tree, uuid
