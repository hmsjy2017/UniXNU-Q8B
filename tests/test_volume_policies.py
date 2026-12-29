"""Synthetic signed inputs for the read-only VerifiedRoot comparison."""
from contextlib import redirect_stderr
from hashlib import sha256, sha384
from io import StringIO
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from volume_policies import BLOCK, HEADER, check_media, check_userdata, verify_header, roundtrip


class Media(unittest.TestCase):
    def test_unaligned_final_block_and_damage(self):
        data = bytes(range(256)) * 4096 + b'last'
        table = b''.join(sha256(data[i:i+BLOCK]).digest() for i in range(0, len(data), BLOCK))
        policy = dict(image_bytes=len(data), image_sha256=sha256(data).hexdigest(),
                      table_sha256=sha256(table).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'test.img'
            path.write_bytes(data)
            check_media(path, policy)
            check_media(path, policy, manifest_digest=sha384(data).digest())
            with self.assertRaisesRegex(ValueError, 'BuildManifest'):
                check_media(path, policy, manifest_digest=bytes(48))
            with self.assertRaisesRegex(ValueError, 'table'):
                check_media(path, dict(policy, table_sha256='00'*32))
            for damaged in (data[:-1], data+b'x', data[:-1]+b'X', b'X'+data[1:]):
                path.write_bytes(damaged)
                with self.assertRaises(ValueError):
                    check_media(path, policy)

    def test_userdata_checks_actual_media_and_stored_tables(self):
        mib = 1 << 20
        policies = {}
        rows = []
        for role in ['OS', 'SystemOS']:
            data = role.encode()
            table = sha256(data).digest()
            policies[role] = dict(image_bytes=len(data), blocks=1, image_sha256=table.hex(),
                                  table_sha256=sha256(table).hexdigest())
            rows.extend([(role, data, 512, 1), (role+'.vroot', table, 4096, 3)])

        rows = rows[::2] + rows[1::2]

        def stage(path, entries, overlap=False, version=2):
            header = bytearray(BLOCK)
            total = (1 + len(entries))*mib
            struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', version, len(entries), total)
            with path.open('wb') as f:
                f.truncate(total)
                for i, (name, data, block, flags) in enumerate(entries):
                    start = mib if overlap else (i + 1)*mib
                    struct.pack_into('<32sQQII32s', header, 24 + 128*i, name.encode(), start,
                                     len(data), block, flags, sha256(data).digest())
                    f.seek(start)
                    f.write(data)
                header[-32:] = sha256(header[:-32]).digest()
                f.seek(0)
                f.write(header)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'userdata.img'
            stage(path, rows[:2], version=1)
            self.assertEqual(check_userdata(path, policies), {'OS', 'SystemOS'})
            stage(path, rows, version=1)
            with self.assertRaises(ValueError):
                check_userdata(path, policies)
            stage(path, rows[:3])
            self.assertEqual(check_userdata(path, policies), {'OS', 'SystemOS', 'OS.vroot'})
            stage(path, rows)
            self.assertEqual(check_userdata(path, policies), {row[0] for row in rows})
            for offset in [mib, 2*mib, 3*mib, 4*mib, 42]:
                stage(path, rows)
                with path.open('r+b') as f:
                    f.seek(offset)
                    f.write(b'X')
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    check_userdata(path, policies)
            for entries, overlap in [(rows, True), (rows[:2], False), (rows[:2]*2, False),
                                     (rows[1:], False), (rows[::-1], False),
                                     (rows[:2]+[('App.vroot', b'x', 4096, 3)], False)]:
                stage(path, entries, overlap)
                with self.assertRaises(ValueError):
                    check_userdata(path, policies)

    def test_temporary_layout_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            media, policies = {}, {}
            for i, role in enumerate(('OS', 'SystemOS', 'App')):
                data = bytes([i])*BLOCK + b'tail'
                table = sha256(data[:BLOCK]).digest()+sha256(data[BLOCK:]).digest()
                media[role] = directory/role
                media[role].write_bytes(data)
                policies[role] = dict(image_bytes=len(data), blocks=2, image_sha256=sha256(data).hexdigest(),
                                      table_sha256=sha256(table).hexdigest())
            before = set(directory.iterdir())
            log = StringIO()
            with redirect_stderr(log):
                report = roundtrip(directory, media, policies, progress=True)
            self.assertIn('assemble OS 100.0%', log.getvalue())
            self.assertIn('read App.vroot 100.0%', log.getvalue())
            self.assertEqual(report['image_bytes'], 7 << 20)
            self.assertEqual(report['offsets']['OS.vroot'], 4 << 20)
            self.assertEqual(report['stored_tables_verified'], list(media))
            with self.assertRaisesRegex(ValueError, 'both OS'):
                roundtrip(directory, {'OS': media['OS']}, policies)
            media['OS'].write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'digest'):
                roundtrip(directory, media, policies)
            self.assertEqual(set(directory.iterdir()), before)

    def test_unsigned_or_wrong_size(self):
        for size in [0, HEADER.size, 544, 545]:
            with self.assertRaises(ValueError):
                verify_header(bytes(size), bytes(395), '', '', '')


class Policy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
            from cryptography.hazmat.primitives import hashes
        except ImportError:
            raise unittest.SkipTest('install cryptography for synthetic signature tests')
        signer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.key = b'VROOTKEY' + signer.public_key().public_numbers().n.to_bytes(384, 'big') + b'\x01\x00\x01'
        cls.pin = sha256(cls.key).hexdigest()
        cls.identity = UUID(int=1)
        cls.image = sha256(b'test').digest()
        header = HEADER.pack(b'VROOT01\0', 1, 160, BLOCK, 0, 4, 1, cls.identity.bytes, cls.image,
                             sha256(cls.image).digest(), bytes.fromhex(cls.pin), 1)
        cls.blob = header + signer.sign(header, padding.PKCS1v15(), hashes.SHA256())

    def test_signed_policy(self):
        args = [self.blob, self.key, self.pin, str(self.identity), self.image.hex()]
        result = verify_header(*args)
        self.assertEqual(result['blocks'], 1)
        self.assertTrue(result['signature_verified'])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'logical.img'
            path.write_bytes(b'test')
            check_media(path, result)
        for index, bad in [(1, bytes(395)), (2, 'ff'*32), (3, str(UUID(int=2))), (4, '00'*32)]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_header(*args[:index], bad, *args[index+1:])
        with self.assertRaisesRegex(ValueError, 'generation'):
            verify_header(*args, min_generation=2)

    def test_signed_bytes_and_signature(self):
        for i in [40, 56, 88, 160, 543]:
            changed = bytearray(self.blob)
            changed[i] ^= 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, 'signature'):
                verify_header(bytes(changed), self.key, self.pin, str(self.identity), self.image.hex())
