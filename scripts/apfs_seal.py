"""Read-only checks of the pinned 26C5035r single-volume APFS images.

Trace NXSB -> container OMAP -> APSB -> volume OMAP. Compare the signed
root with the integrity object and each hashed filesystem metadata node.
Also check the checksummed physical B-tree roots named by the selected
superblock (extent references, snapshot metadata, file extents) so that
missing snapshots and an absent file-extent tree are reported as facts.
This does not walk file extents, select snapshots or evaluate boot policy.
"""
from bisect import bisect_right
from functools import lru_cache
from hashlib import sha256, sha384
from struct import unpack_from
from uuid import UUID

from ci_usb import require
from md0_identity import BLOCK, checksum


def u64(data, offset):
    return unpack_from('<Q', data, offset)[0]


def object_header(block, oid, kind, xid, subtype=0):
    actual, version, typ, sub = unpack_from('<QQII', block, 8)
    require(actual == oid and 0 < version <= xid and (typ, sub) == (kind, subtype)
            and checksum(block) == block[:8], 'wrong APFS object identity or checksum')
    return version


def omap(read, physical, xid):
    """Fixed-size, physical OMAP B-trees of this profile. Resolve at the selected XID."""
    header = read(physical)
    object_header(header, physical, 0x4000000b, xid)
    root = u64(header, 48)

    @lru_cache(maxsize=96)
    def node(address):
        block = read(address)
        top = address == root
        object_header(block, address, 0x40000002 if top else 0x40000003, xid, 11)
        flags, level, count, offset, length = unpack_from('<HHIHH', block, 32)
        start = 56 + offset
        keys = start + length
        end = BLOCK - (40 if top else 0)
        require(flags == (4 | int(top) | (2 if not level else 0)) and level < 12
                and 0 < count*4 <= length and keys <= end, 'invalid OMAP node')
        entries, values = [], []
        for index in range(count):
            key, value = unpack_from('<HH', block, start + index*4)
            require(keys + key + 16 <= end-value and value >= (8 if level else 16), 'invalid OMAP offset')
            entry = unpack_from('<QQ', block, keys+key)
            require(not entries or entries[-1] < entry, 'unsorted OMAP keys')
            entries.append(entry)
            values.append(unpack_from('<Q' if level else '<IIQ', block, end-value))
        return level, entries, values

    def resolve(oid, expected_flags=0):
        addr, expected = root, None
        visited = set()
        while True:
            require(addr not in visited and len(visited) < 12, 'cyclic or excessive OMAP path')
            visited.add(addr)
            level, keys, values = node(addr)
            require(expected is None or expected == level, 'unexpected OMAP depth')
            index = bisect_right(keys, (oid, xid)) - 1
            require(index >= 0, 'no OMAP key before transaction')
            if not level:
                flags, size, block = values[index]
                require(keys[index][0] == oid and size == BLOCK and flags == expected_flags,
                        'missing or incompatible APFS mapping')
                return read(block), keys[index][1]
            addr, = values[index]
            expected = level - 1

    return resolve


def metadata_tree(resolve, root, digest, limit):
    """Check all reachable hashed nodes. Child IDs here are relative to the root."""
    seen = set()
    stack = [(root, digest, None)]
    records = 0
    while stack:
        oid, expected, depth = stack.pop()
        require(oid not in seen and len(seen) < limit, 'repeated or excessive filesystem node')
        seen.add(oid)
        block, _ = resolve(oid, 8)
        require(sha256(block).digest() == expected, 'filesystem node digest mismatch')
        flags, level, count, offset, length = unpack_from('<HHIHH', block, 32)
        top = oid == root
        start = 56 + offset
        end = BLOCK - (40 if top else 0)
        require(block[:32] == bytes(32) and flags == (0x18 | int(top) | (2 if not level else 0))
                and (top or level == depth) and level < 12 and 0 < count*8 <= length
                and start+length <= end, 'invalid hashed filesystem node')
        if top:
            features, size, _, _, _, _, key_count, nodes = unpack_from('<6IQQ', block, end)
            require(features & 0x180 == 0x180 and size == BLOCK and 0 < nodes <= limit,
                    'unexpected filesystem root geometry')
        if not level:
            records += count
            continue
        for index in range(count):
            _, _, back, size = unpack_from('<4H', block, start+8*index)
            require(size == 40 and size <= back <= end-start-length, 'invalid child offset')
            delta, child = unpack_from('<Q32s', block, end-back)
            stack.append((root+delta, child, level-1))
    require(len(seen) == nodes and records == key_count, 'filesystem tree totals disagree')
    return dict(metadata_nodes=len(seen), leaf_records=records)


def btree_root(read, address, subtype, xid, limit):
    """Validate one checksummed physical B-tree root named by the APSB.

    Like the extent-reference, snapshot-metadata and file-extent trees of
    this profile, such roots are addressed by physical block number rather
    than through an OMAP. Only the root node and its btree_info are checked.
    """
    require(0 < address and limit > 0, 'missing physical B-tree root')
    block = read(address)
    object_header(block, address, 0x40000002, xid, subtype)
    flags, level, count, offset, length = unpack_from('<HHIHH', block, 32)
    start = 56 + offset
    end = BLOCK - 40
    fixed = bool(flags & 4)
    require(flags & 1 and level < 12 and (count or not level)
            and count*(4 if fixed else 8) <= length and length > 0 and start + length <= end,
            'invalid physical B-tree root node')
    _, node_size, key_size, val_size, longest_key, longest_val, key_count, node_count = \
        unpack_from('<6IQQ', block, end)
    require(node_size == BLOCK and 0 < node_count <= limit
            and (level or key_count == count)
            and (not level or key_count >= count)
            and longest_key <= BLOCK and longest_val <= BLOCK
            and ((key_size > 0 and val_size > 0) if fixed else key_size == val_size == 0),
            'invalid physical B-tree root info')
    return dict(oid=address, subtype=subtype, level=level, key_count=key_count, node_count=node_count)


def check_apfs(f, length, volume_uuid, expected):
    def read(address):
        require(0 <= address < length // BLOCK, 'APFS address out of range')
        f.seek(BLOCK*address)
        data = f.read(BLOCK)
        require(len(data) == BLOCK, 'short APFS block')
        return data

    nx = read(0)
    xid = object_header(nx, 1, 0x80000001, (1 << 64)-1)
    require(unpack_from('<4sIQ', nx, 32) == (b'NXSB', BLOCK, length//BLOCK)
            and length % BLOCK == 0 and not any(nx[192:184+100*8]), 'expected one APFS volume')
    oid = u64(nx, 184)
    sb, version = omap(read, u64(nx, 160), xid)(oid)
    require(object_header(sb, oid, 13, xid) == version and sb[32:36] == b'APSB'
            and sb[240:256] == UUID(volume_uuid).bytes, 'wrong APFS volume')
    resolve = omap(read, u64(sb, 128), version)
    integrity, extents = unpack_from('<QQ', sb, 1024)
    sealed = bool(u64(sb, 56) & 0x20)
    extentref, snap_meta = unpack_from('<QQ', sb, 144)
    snapshots = u64(sb, 216)
    status = dict(volume_uuid=volume_uuid, transaction=version, file_extents_checked=False,
                  sealed_flag=sealed, integrity_oid=integrity, file_extent_tree_oid=extents)
    role, reserved = unpack_from('<HH', sb, 964)
    require(reserved == 0 and role in (0, 1), 'unexpected APFS volume role')
    require(unpack_from('<II', sb, 120) == (0x40000002, 0x40000002), 'unexpected APFS tree types')
    status.update(volume_role=role, volume_name=sb[704:960].split(b'\0')[0].decode('ascii', 'replace'),
                  volume_group_id=sb[1008:1024].hex(), num_snapshots=snapshots,
                  extentref_tree_oid=extentref, snapshot_meta_tree_oid=snap_meta,
                  snapshot_meta_ext_oid=u64(sb, 1000))
    require(extentref and snap_meta, 'missing APFS metadata tree reference')
    status['extentref_tree'] = btree_root(read, extentref, 15, version, length//BLOCK)
    snapshot_tree = btree_root(read, snap_meta, 16, version, length//BLOCK)
    require(snapshot_tree['key_count'] == snapshots, 'snapshot metadata count disagrees with APSB')
    status['snapshot_metadata_tree'] = snapshot_tree
    if not sealed:
        require(not integrity and not extents, 'inconsistent APFS seal fields')
        root, transaction = resolve(u64(sb, 136))
        require(object_header(root, u64(sb, 136), 2, version, 14) == transaction and
                not (unpack_from('<H', root, 32)[0] & 8), 'unexpected unsealed filesystem root')
        return dict(status, metadata_tree_verified=False, reason='no seal in selected APFS superblock')
    require(integrity and extents, 'missing APFS seal fields')
    require(unpack_from('<I', sb, 1040)[0] == 0x40000002, 'unexpected APFS file extent tree type')
    status['file_extent_tree'] = btree_root(read, extents, 31, version, length//BLOCK)
    meta, transaction = resolve(integrity)
    require(object_header(meta, integrity, 30, version) == transaction and
            unpack_from('<IIIIQ', meta, 32) == (2, 0, 1, 128, 0), 'invalid APFS integrity metadata')
    require(meta[128:160] == expected, 'APFS root differs from the ticket component')
    summary = metadata_tree(resolve, u64(sb, 136), expected, length//BLOCK)
    return dict(status, **summary, root_sha256=expected.hex(), metadata_tree_verified=True)


def root_digest(path, tag, digest):
    data = path.read_bytes()
    prefix = bytes.fromhex('3081e21604494d34501604') + tag.encode('ascii') + bytes.fromhex('1601300481d0')
    require(len(data) == 229 and sha384(data).digest() == digest and data.startswith(prefix)
            and unpack_from('<4I', data, len(prefix)) == (2, 0, 1, 32), 'wrong root hash IM4P')
    return data[37:69]
