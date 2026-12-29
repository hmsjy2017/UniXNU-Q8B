"""Synthetic 4 KiB OMAP and hashed tree fixtures. No Apple files."""
from hashlib import sha256, sha384
from io import BytesIO
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from apfs_seal import BLOCK, check_apfs, checksum, root_digest

UID = UUID(int=123)


def fixture():
    blocks = [bytearray(BLOCK) for _ in range(13)]

    def header(index, oid, kind, subtype=0):
        b = blocks[index]
        struct.pack_into('<QQII', b, 8, oid, 5, kind, subtype)
        return b

    def omap(addr, entries):
        struct.pack_into('<Q', header(addr, addr, 0x4000000b), 48, addr+1)
        node = header(addr+1, addr+1, 0x40000002, 11)
        struct.pack_into('<HHIHH', node, 32, 7, 0, len(entries), 0, 64)
        for i, (oid, flags, pa) in enumerate(entries):
            back = 16*(i+1)
            struct.pack_into('<HH', node, 56+i*4, 16*i, back)
            struct.pack_into('<QQ', node, 120+16*i, oid, 5)
            struct.pack_into('<IIQ', node, BLOCK-40-back, flags, BLOCK, pa)

    nx = header(0, 1, 0x80000001)
    struct.pack_into('<4sIQ', nx, 32, b'NXSB', BLOCK, len(blocks))
    struct.pack_into('<Q', nx, 160, 1)
    struct.pack_into('<Q', nx, 184, 100)
    omap(1, [(100, 0, 3)])
    sb = header(3, 100, 13)
    sb[32:36] = b'APSB'
    sb[240:256] = UID.bytes
    sb[704:712] = b'Fixture\0'
    struct.pack_into('<Q', sb, 56, 32)
    struct.pack_into('<QQ', sb, 128, 4, 201)
    struct.pack_into('<QQ', sb, 1024, 200, 12)
    struct.pack_into('<II', sb, 120, 0x40000002, 0x40000002)
    struct.pack_into('<Q', sb, 144, 10)
    struct.pack_into('<Q', sb, 152, 11)
    struct.pack_into('<H', sb, 964, 1)
    struct.pack_into('<I', sb, 1040, 0x40000002)
    omap(4, [(200, 0, 6), (201, 8, 7), (202, 8, 8)])
    meta = header(6, 200, 30)
    struct.pack_into('<IIIIQ', meta, 32, 2, 0, 1, 128, 0)
    struct.pack_into('<HHIHH', blocks[8], 32, 26, 0, 1, 0, 8)
    root = blocks[7]
    struct.pack_into('<HHIHH', root, 32, 25, 1, 1, 0, 8)
    struct.pack_into('<4H', root, 56, 0, 8, 40, 40)
    struct.pack_into('<Q32s', root, BLOCK-80, 1, sha256(blocks[8]).digest())
    struct.pack_into('<6IQQ', root, BLOCK-40, 0x180, BLOCK, 0, 0, 0, 0, 1, 2)
    digest = sha256(root).digest()
    meta[128:160] = digest
    # Physical B-tree roots named by the superblock: extentref, snapmeta, fext.
    for block in blocks[:7]:
        block[:8] = checksum(block)
    btree(blocks, 10, 10, 15)
    btree(blocks, 11, 11, 16)
    btree(blocks, 12, 12, 31, fixed=True, flags=7)
    return blocks, digest


def btree(blocks, index, oid, subtype, *, count=0, key_count=0, level=0, flags=None,
          offset=0, length=None, fixed=False, info=None):
    """Rewrite one checksummed physical B-tree root block of the fixture."""
    b = blocks[index]
    b[:] = bytes(BLOCK)
    struct.pack_into('<QQII', b, 8, oid, 5, 0x40000002, subtype)
    if flags is None:
        flags = 1 | (4 if fixed else 0) | (0 if level else 2)
    if length is None:
        length = max(64, count*(4 if fixed else 8))
    struct.pack_into('<HHIHH', b, 32, flags, level, count, offset, length)
    node_size, key_size, val_size, longest_key, longest_val, key_count, node_count = info or (
        BLOCK, 16 if fixed else 0, 16 if fixed else 0, 16 if fixed and count else 0,
        16 if fixed and count else 0, key_count, 1)
    struct.pack_into('<6IQQ', b, BLOCK-40, 0x12, node_size, key_size, val_size,
                     longest_key, longest_val, key_count, node_count)
    b[:8] = checksum(b)
    return b


class Seal(unittest.TestCase):
    def test_tree_and_signed_root(self):
        blocks, digest = fixture()
        data = b''.join(blocks)
        report = check_apfs(BytesIO(data), len(data), str(UID), digest)
        self.assertEqual((report['metadata_nodes'], report['leaf_records']), (2, 1))
        self.assertFalse(report['file_extents_checked'])
        self.assertTrue(report['sealed_flag'] and report['metadata_tree_verified'])
        self.assertEqual(report['volume_role'], 1)
        self.assertEqual(report['volume_name'], 'Fixture')
        self.assertEqual(report['num_snapshots'], 0)
        self.assertEqual(report['extentref_tree_oid'], 10)
        self.assertEqual(report['snapshot_meta_tree_oid'], 11)
        self.assertEqual(report['snapshot_meta_ext_oid'], 0)
        self.assertEqual(report['volume_group_id'], '00'*16)
        self.assertEqual((report['extentref_tree']['oid'], report['extentref_tree']['subtype'],
                          report['extentref_tree']['level'], report['extentref_tree']['key_count']),
                         (10, 15, 0, 0))
        self.assertEqual((report['snapshot_metadata_tree']['oid'], report['snapshot_metadata_tree']['subtype']),
                         (11, 16))
        self.assertEqual((report['file_extent_tree']['oid'], report['file_extent_tree']['subtype'],
                          report['file_extent_tree']['key_count']), (12, 31, 0))
        for uuid, expected in [(str(UUID(int=1)), digest), (str(UID), bytes(32))]:
            with self.assertRaises(ValueError):
                check_apfs(BytesIO(data), len(data), uuid, expected)

    def test_unsealed_restore_image_is_not_a_successful_seal(self):
        blocks, digest = fixture()
        struct.pack_into('<Q', blocks[3], 56, 0)
        struct.pack_into('<QQ', blocks[3], 1024, 0, 0)
        struct.pack_into('<I', blocks[5], BLOCK-40-32, 0)
        struct.pack_into('<QQIIH', blocks[7], 8, 201, 5, 2, 14, 1)
        for index in (3, 5, 7):
            blocks[index][:8] = checksum(blocks[index])
        data = b''.join(blocks)
        report = check_apfs(BytesIO(data), len(data), str(UID), digest)
        self.assertFalse(report['sealed_flag'] or report['metadata_tree_verified'])
        self.assertNotIn('root_sha256', report)
        self.assertEqual(report['reason'], 'no seal in selected APFS superblock')
        self.assertEqual((report['extentref_tree']['oid'], report['snapshot_metadata_tree']['oid']), (10, 11))
        # A restore-style superblock still must carry consistent snapshot metadata.
        self.assertEqual(report['num_snapshots'], 0)
        self.assertEqual(report['volume_role'], 1)
        self.assertEqual(report['volume_name'], 'Fixture')

    def test_fixture_geometry_is_self_consistent(self):
        blocks, _ = fixture()
        for index in (10, 11, 12):
            self.assertEqual(blocks[index][:8], checksum(blocks[index]))
            self.assertEqual(struct.unpack_from('<Q', blocks[index], 8)[0], index)

    def test_missing_or_inconsistent_metadata_tree_references(self):
        def reject(mutate, message):
            blocks, digest = fixture()
            mutate(blocks)
            data = b''.join(blocks)
            with self.assertRaisesRegex(ValueError, message):
                check_apfs(BytesIO(data), len(data), str(UID), digest)

        def sb(blocks, offset, fmt, value):
            struct.pack_into(fmt, blocks[3], offset, value)
            blocks[3][:8] = checksum(blocks[3])

        reject(lambda b: sb(b, 144, '<Q', 0), 'missing APFS metadata tree reference')
        reject(lambda b: sb(b, 152, '<Q', 0), 'missing APFS metadata tree reference')
        reject(lambda b: sb(b, 216, '<Q', 1), 'snapshot metadata count disagrees')
        reject(lambda b: sb(b, 216, '<Q', 1 << 63), 'snapshot metadata count disagrees')
        # Two snapshot records in the tree must agree with the superblock count.
        def two_snapshots(blocks):
            btree(blocks, 11, 11, 16, count=2, key_count=2)
        blocks, digest = fixture()
        two_snapshots(blocks)
        struct.pack_into('<Q', blocks[3], 216, 2)
        blocks[3][:8] = checksum(blocks[3])
        data = b''.join(blocks)
        report = check_apfs(BytesIO(data), len(data), str(UID), digest)
        self.assertEqual((report['num_snapshots'], report['snapshot_metadata_tree']['key_count']), (2, 2))
        struct.pack_into('<Q', blocks[3], 216, 1)
        blocks[3][:8] = checksum(blocks[3])
        data = b''.join(blocks)
        with self.assertRaisesRegex(ValueError, 'snapshot metadata count disagrees'):
            check_apfs(BytesIO(data), len(data), str(UID), digest)

    def test_volume_identity_role_and_tree_types(self):
        def reject(mutate, message):
            blocks, digest = fixture()
            mutate(blocks)
            data = b''.join(blocks)
            with self.assertRaisesRegex(ValueError, message):
                check_apfs(BytesIO(data), len(data), str(UID), digest)

        def sb(blocks, offset, fmt, *value):
            struct.pack_into(fmt, blocks[3], offset, *value)
            blocks[3][:8] = checksum(blocks[3])

        for role in (2, 4, 0x41, 0xffff):
            reject(lambda b, r=role: sb(b, 964, '<H', r), 'unexpected APFS volume role')
        reject(lambda b: sb(b, 966, '<H', 1), 'unexpected APFS volume role')
        reject(lambda b: sb(b, 120, '<I', 0x40000003), 'unexpected APFS tree types')
        reject(lambda b: sb(b, 124, '<I', 0x40000003), 'unexpected APFS tree types')
        reject(lambda b: sb(b, 1040, '<I', 0x4000000b), 'unexpected APFS file extent tree type')
        reject(lambda b: sb(b, 1040, '<I', 0), 'unexpected APFS file extent tree type')
        # USER role (0) is seen on the cryptex volumes in this profile.
        blocks, digest = fixture()
        sb(blocks, 964, '<H', 0)
        data = b''.join(blocks)
        self.assertEqual(check_apfs(BytesIO(data), len(data), str(UID), digest)['volume_role'], 0)
        blocks, digest = fixture()
        blocks[3][704:712] = b'App\0\0\0\0\0'
        blocks[3][:8] = checksum(blocks[3])
        data = b''.join(blocks)
        self.assertEqual(check_apfs(BytesIO(data), len(data), str(UID), digest)['volume_name'], 'App')

    def test_physical_btree_root_damage_is_rejected(self):
        def reject(mutate, message):
            blocks, digest = fixture()
            mutate(blocks)
            data = b''.join(blocks)
            with self.assertRaisesRegex(ValueError, message):
                check_apfs(BytesIO(data), len(data), str(UID), digest)

        # Wrong object identity, subtype or checksum.
        reject(lambda b: (b[10].__setitem__(28, 16), b[10].__setitem__(slice(0, 8), checksum(b[10]))),
               'wrong APFS object identity')
        reject(lambda b: (b[12].__setitem__(28, 30), b[12].__setitem__(slice(0, 8), checksum(b[12]))),
               'wrong APFS object identity')
        reject(lambda b: b[11].__setitem__(slice(0, 8), bytes(8)), 'wrong APFS object identity')
        # Checksum recomputed after clearing the ROOT flag: node shape alone is not enough.
        def clear_root(b):
            block = btree(b, 11, 11, 16)
            struct.pack_into('<H', block, 32, 0x2)
            block[:8] = checksum(block)
        reject(clear_root, 'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, flags=0x6), 'invalid physical B-tree root node')
        reject(lambda b: btree(b, 12, 12, 31, flags=0x2, fixed=True), 'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, count=0xffffffff, length=64),
               'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, count=2, key_count=2, length=8),
               'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, offset=0xffff, length=64),
               'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, length=0), 'invalid physical B-tree root node')
        reject(lambda b: btree(b, 10, 10, 15, level=12), 'invalid physical B-tree root node')
        # btree_info must describe a 4096-byte tree within this image and agree on counts.
        reject(lambda b: btree(b, 10, 10, 15, count=2, key_count=1, level=1),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 10, 10, 15, count=2, key_count=1, level=1, info=(
            BLOCK, 0, 0, 8, 20, 1, 1)), 'invalid physical B-tree root info')
        reject(lambda b: btree(b, 10, 10, 15, info=(2048, 0, 0, 0, 0, 0, 1)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 10, 10, 15, info=(BLOCK, 0, 0, 0, 0, 0, 0)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 10, 10, 15, info=(BLOCK, 0, 0, 0, 0, 0, 1 << 20)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 10, 10, 15, info=(BLOCK, 16, 16, 0, 0, 0, 1)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 12, 12, 31, fixed=True, flags=7, info=(BLOCK, 0, 0, 0, 0, 0, 1)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 12, 12, 31, fixed=True, flags=7, info=(BLOCK, 16, 0, 0, 0, 0, 1)),
               'invalid physical B-tree root info')
        reject(lambda b: btree(b, 12, 12, 31, fixed=True, flags=7, count=2, key_count=1),
               'invalid physical B-tree root info')
        # The roots must lie inside the image even when every header byte is valid.
        struct_oid = lambda b: (struct.pack_into('<Q', b[3], 144, 13), b[3].__setitem__(slice(0, 8), checksum(b[3])))
        reject(struct_oid, 'APFS address out of range')
        struct_oid = lambda b: (struct.pack_into('<Q', b[3], 1032, 14), b[3].__setitem__(slice(0, 8), checksum(b[3])))
        reject(struct_oid, 'APFS address out of range')

    def test_omap_cycle_oversized_and_truncated_images(self):
        blocks, digest = fixture()
        # Turn the volume OMAP root (block 5) into a branch pointing to itself.
        node = blocks[5]
        node[:] = bytes(BLOCK)
        struct.pack_into('<QQII', node, 8, 5, 5, 0x40000002, 11)
        struct.pack_into('<HHIHH', node, 32, 5, 1, 1, 0, 64)
        struct.pack_into('<HH', node, 56, 0, 8)
        struct.pack_into('<QQ', node, 120, 200, 5)
        struct.pack_into('<Q', node, BLOCK-40-8, 5)
        node[:8] = checksum(node)
        data = b''.join(blocks)
        with self.assertRaisesRegex(ValueError, 'cyclic or excessive OMAP path'):
            check_apfs(BytesIO(data), len(data), str(UID), digest)
        # A branch with an impossible level jump is not accepted either.
        blocks, digest = fixture()
        node = blocks[5]
        node[:] = bytes(BLOCK)
        struct.pack_into('<QQII', node, 8, 5, 5, 0x40000002, 11)
        struct.pack_into('<HHIHH', node, 32, 5, 11, 1, 0, 64)
        struct.pack_into('<HH', node, 56, 0, 8)
        struct.pack_into('<QQ', node, 120, 200, 5)
        struct.pack_into('<Q', node, BLOCK-40-8, 5)
        node[:8] = checksum(node)
        data = b''.join(blocks)
        with self.assertRaisesRegex(ValueError, 'cyclic or excessive OMAP path'):
            check_apfs(BytesIO(data), len(data), str(UID), digest)
        # Oversized TOC counts and offsets are refused before any variable read.
        blocks, digest = fixture()
        struct.pack_into('<I', blocks[5], 36, 0xffffffff)
        blocks[5][:8] = checksum(blocks[5])
        data = b''.join(blocks)
        with self.assertRaisesRegex(ValueError, 'invalid OMAP node'):
            check_apfs(BytesIO(data), len(data), str(UID), digest)
        blocks, digest = fixture()
        struct.pack_into('<I', blocks[5], 36, 0xffffffff)
        struct.pack_into('<H', blocks[5], 42, 0xffff)
        blocks[5][:8] = checksum(blocks[5])
        data = b''.join(blocks)
        with self.assertRaisesRegex(ValueError, 'invalid OMAP node'):
            check_apfs(BytesIO(data), len(data), str(UID), digest)
        # Truncated containers are rejected before reading the superblock.
        blocks, digest = fixture()
        data = b''.join(blocks)
        for bad in (data[:-1], data[:-BLOCK], data[:BLOCK]):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                check_apfs(BytesIO(bad), len(bad), str(UID), digest)

        # Branch roots are accepted when their TOC and btree_info agree.
        blocks, digest = fixture()
        btree(blocks, 10, 10, 15, count=2, key_count=7, level=1, info=(
            BLOCK, 0, 0, 16, 8, 7, 3))
        btree(blocks, 12, 12, 31, count=2, key_count=5, level=1, fixed=True, flags=7, info=(
            BLOCK, 16, 16, 16, 16, 5, 2))
        data = b''.join(blocks)
        report = check_apfs(BytesIO(data), len(data), str(UID), digest)
        self.assertEqual((report['extentref_tree']['level'], report['extentref_tree']['key_count'],
                          report['extentref_tree']['node_count']), (1, 7, 3))
        self.assertEqual((report['file_extent_tree']['level'], report['file_extent_tree']['key_count']), (1, 5))

    def test_damaged_object_or_mapping(self):
        for index, offset in [(0, 32), (1, 48), (2, 56), (3, 56), (4, 48), (5, 120),
                              (6, 36), (7, 320), (8, 2500)]:
            blocks, digest = fixture()
            blocks[index][offset] ^= 32
            if index < 7:
                blocks[index][:8] = checksum(blocks[index])
            data = b''.join(blocks)
            with self.subTest(block=index), self.assertRaises(ValueError):
                check_apfs(BytesIO(data), len(data), str(UID), digest)

    def test_root_component(self):
        data = (bytes.fromhex('3081e21604494d34501604697379731601300481d0') +
                struct.pack('<4I', 2, 0, 1, 32) + bytes(range(192)))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'root.im4p'
            path.write_bytes(data)
            digest = sha384(data).digest()
            self.assertEqual(root_digest(path, 'isys', digest), bytes(range(32)))
            for tag, expected in [('cssy', digest), ('isys', bytes(48))]:
                with self.assertRaises(ValueError):
                    root_digest(path, tag, expected)
