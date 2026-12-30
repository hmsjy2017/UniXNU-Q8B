"""Host tests for the sheng owner boot-auth reference (VerifiedRoot mirror)."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import owner_boot_auth as owner

try:
    from cryptography.hazmat.primitives.asymmetric import rsa
except Exception:  # pragma: no cover
    rsa = None


@unittest.skipUnless(rsa is not None, 'cryptography required for owner boot-auth tests')
class OwnerBootAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.uuid = owner.UUID('01e286f1-f4dd-4b2f-99d9-4973337fc788')
        # 3 full blocks + a 512-byte tail: exercises partial final block rules.
        cls.image = bytes((i * 23 + i // 4096) & 255 for i in range(4096 * 3 + 512))
        cls.envelope, cls.anchor = owner.make_manifest(cls.image, cls.key, cls.uuid, 7)

    def test_sheng_golden_owner_digest(self):
        pairs = [(role, bytes.fromhex(digest)) for role, digest in owner.SHENG_GOLDEN_MANIFEST_SHA384.items()]
        self.assertEqual(owner.owner_boot_set_digest(pairs).hex(), owner.SHENG_GOLDEN_DIGEST)
        # The C implementation concatenates role bytes in kernel order (OS then SystemOS).
        self.assertEqual(owner.owner_boot_set_digest(pairs[::-1]).hex() != owner.SHENG_GOLDEN_DIGEST, True)

    def test_owner_digest_rejects_bad_roles(self):
        good = bytes.fromhex(owner.SHENG_GOLDEN_MANIFEST_SHA384[1])
        for pairs in [[], [(0, good)], [(3, good)], [(1, good), (1, good)],
                      [(1, good[:-1])], [(1, 'x')]]:
            with self.subTest(pairs=pairs), self.assertRaises(owner.OwnerAuthError):
                owner.owner_boot_set_digest(pairs)

    def test_anchor_layout(self):
        anchor = owner.anchor_from_public_key(self.key.public_key())
        self.assertEqual(len(anchor), owner.KEY_BYTES)
        self.assertEqual(anchor[:8], b'VROOTKEY')
        self.assertEqual(anchor[392:], b'\x01\x00\x01')
        self.assertEqual(anchor[8] & 0x80, 0x80)
        self.assertEqual(anchor[391] & 1, 1)
        self.assertEqual(owner._check_anchor(anchor), anchor)

    def test_open_manifest_and_header(self):
        view = owner.open_manifest(self.envelope, self.anchor, 7)
        self.assertEqual((view.image_bytes, view.block_count, view.generation),
                         (len(self.image), 4, 7))
        self.assertEqual(view.volume_uuid, self.uuid.bytes)
        self.assertEqual(view.image_sha256, hashlib.sha256(self.image).digest())
        self.assertFalse(view.header_only)
        for index in range(4):
            start = index * 4096
            view.verify_block(index, self.image[start:start + 4096])

        header_only = owner.open_header(self.envelope[:544], self.anchor, 7)
        self.assertTrue(header_only.header_only)
        self.assertEqual(header_only.image_bytes, len(self.image))
        with self.assertRaisesRegex(owner.OwnerAuthError, 'header-only'):
            header_only.verify_block(0, self.image[:4096])
        # A full envelope is not accepted by the header-only entry point.
        with self.assertRaises(owner.OwnerAuthError):
            owner.open_header(self.envelope, self.anchor, 7)
        # Generation is a rollback floor: equal passes, higher minimum fails.
        with self.assertRaisesRegex(owner.OwnerAuthError, 'stale'):
            owner.open_manifest(self.envelope, self.anchor, 8)

    def test_tampering_is_rejected(self):
        good = self.envelope
        cases = {
            'header bit': (bytes([good[0] ^ 1]) + good[1:], 'manifest'),
            'signature bit': (good[:160] + bytes([good[160] ^ 1]) + good[161:], 'manifest'),
            'table bit': (good[:-1] + bytes([good[-1] ^ 1]), 'manifest'),
            'truncated': (good[:-1], 'manifest'),
            'appended': (good + b'\0', 'manifest'),
        }
        for name, (bad, _) in cases.items():
            with self.subTest(name=name), self.assertRaises(owner.OwnerAuthError):
                owner.open_manifest(bad, self.anchor, 7)
        with self.assertRaises(owner.OwnerAuthError):
            owner.open_manifest(good, owner.anchor_from_public_key(self.other.public_key()), 7)

    def test_wrong_anchor_and_bad_geometry(self):
        with self.assertRaisesRegex(owner.OwnerAuthError, 'wrong anchor size'):
            owner.open_manifest(self.envelope, self.anchor[:-1], 7)
        bad_anchor = bytearray(self.anchor)
        bad_anchor[0] ^= 1
        with self.assertRaises(owner.OwnerAuthError):
            owner.open_manifest(self.envelope, bytes(bad_anchor), 7)
        with self.assertRaises(owner.OwnerAuthError):
            owner.open_manifest(self.envelope, self.anchor, 0)
        # A signed header claiming a geometry that disagrees with its own hash table.
        with self.assertRaises(owner.OwnerAuthError):
            owner.make_manifest(self.image, self.key, self.uuid, 0)
        # Wrong key size is refused before any signing work.
        small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaisesRegex(owner.OwnerAuthError, 'RSA-3072'):
            owner.make_manifest(self.image, small, self.uuid, 1)

    def test_block_verification_rules(self):
        view = owner.open_manifest(self.envelope, self.anchor, 7)
        for bad_index in (-1, 4, 100):
            with self.subTest(index=bad_index), self.assertRaisesRegex(owner.OwnerAuthError, 'out of range'):
                view.verify_block(bad_index, self.image[:4096])
        with self.assertRaisesRegex(owner.OwnerAuthError, 'length'):
            view.verify_block(3, self.image[3 * 4096:-1])
        with self.assertRaisesRegex(owner.OwnerAuthError, 'length'):
            view.verify_block(0, self.image[:4095])
        with self.assertRaisesRegex(owner.OwnerAuthError, 'digest'):
            view.verify_block(0, b'\0' * 4096)
        with self.assertRaisesRegex(owner.OwnerAuthError, 'digest'):
            view.verify_block(3, bytes(512))
        # The tail block accepts exactly its 512 bytes, not a zero-padded 4 KiB block.
        view.verify_block(3, self.image[3 * 4096:])
        with self.assertRaises(owner.OwnerAuthError):
            view.verify_block(3, self.image[3 * 4096:] + bytes(4096 - 512))

    def test_owner_chain_combination(self):
        """The documented sheng construction: role-tagged manifest digests -> owner hash."""
        env2, _ = owner.make_manifest(b'system-os-image' * 300, self.key, owner.UUID(int=42), 3)
        digest = owner.owner_boot_set_digest([
            (owner.ROLE_OS, hashlib.sha384(self.envelope).digest()),
            (owner.ROLE_SYSTEMOS, hashlib.sha384(env2).digest())])
        self.assertEqual(len(digest), 48)
        # Different manifest bytes for the same role change the digest.
        other = owner.owner_boot_set_digest([
            (owner.ROLE_OS, hashlib.sha384(self.envelope[:-1] + b'\0').digest()),
            (owner.ROLE_SYSTEMOS, hashlib.sha384(env2).digest())])
        self.assertNotEqual(digest, other)


    def test_publish_owner_boot_manifest(self):
        cache_uuid = owner.UUID('8846fe78-2910-4297-af97-d59bb6f8fc16')
        cache_env, _ = owner.make_manifest(b'cache' * 2000, self.key, cache_uuid, 7)
        props = {'model': b'Mac\0'}
        status, out, digest = owner.publish_owner_boot_manifest(
            props, 6, str(self.uuid), self.envelope, 7, str(cache_uuid), cache_env, self.anchor, 7)
        self.assertEqual(status, owner.PUBLISH_OK)
        self.assertEqual(digest, out['boot-manifest-hash'])
        self.assertEqual(len(out['boot-manifest-hash']), 48)
        self.assertEqual(out['owner-boot-manifest-domain'], owner.OWNER_DOMAIN)
        expected = owner.owner_boot_set_digest([
            (owner.ROLE_OS, hashlib.sha384(self.envelope).digest()),
            (owner.ROLE_SYSTEMOS, hashlib.sha384(cache_env).digest())])
        self.assertEqual(digest, expected)
        # The caller's mapping is never modified in place.
        self.assertEqual(props, {'model': b'Mac\0'})

    def test_publish_refuses_prepared_apple_identity_and_conflicts(self):
        cache_uuid = owner.UUID('8846fe78-2910-4297-af97-d59bb6f8fc16')
        cache_env, _ = owner.make_manifest(b'cache' * 2000, self.key, cache_uuid, 7)
        args = (str(self.uuid), self.envelope, 7, str(cache_uuid), cache_env, self.anchor, 7)
        for props in [{'boot-manifest-hash': bytes(48)}, {'owner-boot-manifest-domain': owner.OWNER_DOMAIN},
                      {'boot-manifest-hash': bytes(48), 'owner-boot-manifest-domain': b'x'}]:
            with self.subTest(props=props):
                status, out, digest = owner.publish_owner_boot_manifest(props, 6, *args)
                self.assertEqual(status, owner.PUBLISH_CONFLICT)
                self.assertIsNone(out)
                self.assertIsNone(digest)

    def test_publish_refuses_untrusted_or_mismatched_inputs(self):
        cache_uuid = owner.UUID('8846fe78-2910-4297-af97-d59bb6f8fc16')
        cache_env, _ = owner.make_manifest(b'cache' * 2000, self.key, cache_uuid, 7)
        other_anchor = owner.anchor_from_public_key(self.other.public_key())
        # Same physical device for root and cache must refuse (sheng: rootDevice == cacheDevice).
        for label, root_dev, cache_dev, root_uuid, root_env, cache_uuid_arg, cache_env_arg, anchor in [
                ('same device', 6, 6, str(self.uuid), self.envelope, str(cache_uuid), cache_env, self.anchor),
                ('wrong root uuid', 6, 7, str(cache_uuid), self.envelope, str(cache_uuid), cache_env, self.anchor),
                ('wrong cache uuid', 6, 7, str(self.uuid), self.envelope, str(self.uuid), cache_env, self.anchor),
                ('wrong anchor', 6, 7, str(self.uuid), self.envelope, str(cache_uuid), cache_env, other_anchor),
                ('stale cache manifest', 6, 7, str(self.uuid), self.envelope, str(cache_uuid), cache_env[:1], self.anchor)]:
            with self.subTest(label=label):
                status, out, digest = owner.publish_owner_boot_manifest(
                    {}, root_dev, root_uuid, root_env, cache_dev, cache_uuid_arg, cache_env_arg, anchor, 7)
                self.assertEqual(status, owner.PUBLISH_BAD_INPUT)
                self.assertIsNone(out)
        status, out, _ = owner.publish_owner_boot_manifest({}, None, str(self.uuid), self.envelope, 7,
                                                           str(cache_uuid), cache_env, self.anchor, 7)
        self.assertEqual(status, owner.PUBLISH_BAD_INPUT)


if __name__ == '__main__':
    unittest.main()
