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
    blocks = [bytearray(BLOCK) for _ in range(10)]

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
    struct.pack_into('<Q', sb, 56, 32)
    struct.pack_into('<QQ', sb, 128, 4, 201)
    struct.pack_into('<QQ', sb, 1024, 200, 1000)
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
    for block in blocks[:7]:
        block[:8] = checksum(block)
    return blocks, digest


class Seal(unittest.TestCase):
    def test_tree_and_signed_root(self):
        blocks, digest = fixture()
        data = b''.join(blocks)
        report = check_apfs(BytesIO(data), len(data), str(UID), digest)
        self.assertEqual((report['metadata_nodes'], report['leaf_records']), (2, 1))
        self.assertFalse(report['file_extents_checked'])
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
