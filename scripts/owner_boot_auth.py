"""Host reference for the sheng owner boot chain (VerifiedRoot + owner manifest domain).

This mirrors the pinned VerifiedRoot C implementation (src/verified_root.c:
vr_open / vr_open_header / vr_verify_block) and the owner boot-set digest that
UniXNU-sheng publishes through /chosen (offline-owner-boot-manifest.patch).
It is verification-only: no key is embedded, no device identity is assumed and
nothing produced here is Apple personalization or a boot authorization by itself.

Trust model (same as UniXNU-sheng):
  * the anchor (395-byte VROOTKEY blob) is supplied out of band and must be
    pinned independently of the manifest it verifies;
  * the manifest header is signed RSA-3072 PKCS#1 v1.5 SHA-256 over its first
    160 bytes; the table of SHA-256 block digests is covered by the header;
  * the owner-domain digest binds the exact signed manifests of the OS (role 1)
    and SystemOS (role 2) boot volumes under the domain separation string.
"""
from __future__ import annotations

import hashlib
import struct
from uuid import UUID

HEADER_BYTES = 160
SIGNATURE_BYTES = 384
KEY_BYTES = 395
BLOCK_BYTES = 4096
MAGIC = b'VROOT01\0'
KEY_MAGIC = b'VROOTKEY'
OWNER_DOMAIN = b'VerifiedRoot.OwnerBootSet.v1\0'
ROLE_OS = 1
ROLE_SYSTEMOS = 2

try:  # cryptography is optional at import time; verify_* raises if needed
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except Exception:  # pragma: no cover - exercised on hosts without cryptography
    rsa = None


class OwnerAuthError(ValueError):
    """A manifest, anchor or block failed the owner-chain verification rules."""


def _need(condition, message):
    if not condition:
        raise OwnerAuthError(message)


def _require_crypto():
    _need(rsa is not None, 'owner_boot_auth requires cryptography>=40')


def _sha256(data):
    return hashlib.sha256(data).digest()


def anchor_from_public_key(public_key):
    """Build the 395-byte VROOTKEY blob for an RSA-3072 public key (e=65537)."""
    numbers = public_key.public_numbers()
    _need(isinstance(public_key, rsa.RSAPublicKey) and numbers.e == 65537 and
          public_key.key_size == 3072, 'require an RSA-3072 public key with e=65537')
    modulus = numbers.n.to_bytes(384, 'big')
    _need(modulus[0] & 0x80 and modulus[-1] & 1, 'invalid RSA-3072 modulus')
    return KEY_MAGIC + modulus + b'\x01\x00\x01'


def _check_anchor(anchor):
    _need(isinstance(anchor, (bytes, bytearray)) and len(anchor) == KEY_BYTES, 'wrong anchor size')
    anchor = bytes(anchor)
    _need(anchor[:8] == KEY_MAGIC, 'wrong anchor magic')
    _need(anchor[8] & 0x80 and anchor[391] & 1, 'invalid anchor modulus')
    _need(anchor[392:] == b'\x01\x00\x01', 'unexpected anchor exponent')
    return anchor


def _rsa_verify(anchor, message, signature):
    """Verify an RSA-3072 PKCS#1 v1.5 SHA-256 signature using only the VROOTKEY blob."""
    _require_crypto()
    _need(len(signature) == SIGNATURE_BYTES, 'wrong signature size')
    n = int.from_bytes(anchor[8:392], 'big')
    e = int.from_bytes(anchor[392:395], 'big')
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


class View:
    """Authenticated view of one owner policy (mirrors struct vr_view)."""

    __slots__ = ('hashes', 'image_bytes', 'block_count', 'generation', 'volume_uuid', 'image_sha256',
                 'header_only')

    def __init__(self, hashes, image_bytes, block_count, generation, volume_uuid, image_sha256, header_only):
        self.hashes = hashes
        self.image_bytes = image_bytes
        self.block_count = block_count
        self.generation = generation
        self.volume_uuid = volume_uuid
        self.image_sha256 = image_sha256
        self.header_only = header_only

    def verify_block(self, index, data):
        """Same predicate as vr_verify_block: index, exact length and digest."""
        _need(self.hashes is not None, 'header-only view cannot verify blocks')
        _need(isinstance(index, int) and 0 <= index < self.block_count, 'block index out of range')
        remaining = self.image_bytes - index * BLOCK_BYTES
        expected_size = remaining if remaining < BLOCK_BYTES else BLOCK_BYTES
        data = bytes(data)
        _need(len(data) == expected_size, 'block length mismatch')
        expected = self.hashes[index * 32:(index + 1) * 32]
        _need(expected != b'' and _sha256(data) == expected, 'block digest mismatch')


def _parse_header(blob, anchor, minimum_generation):
    blob = bytes(blob)
    header = blob[:HEADER_BYTES]
    _need(len(header) == HEADER_BYTES, 'truncated manifest header')
    _need(header[:8] == MAGIC, 'wrong manifest magic')
    version, hdr_len, block_len, reserved = struct.unpack_from('<4I', header, 8)
    _need(version == 1 and hdr_len == HEADER_BYTES and block_len == BLOCK_BYTES and reserved == 0,
          'unexpected manifest geometry')
    image_bytes, count = struct.unpack_from('<QQ', header, 24)
    expected_count = (image_bytes + BLOCK_BYTES - 1) // BLOCK_BYTES
    _need(image_bytes > 0 and count == expected_count, 'inconsistent image geometry')
    _need(count <= (2**64 - 1 - HEADER_BYTES - SIGNATURE_BYTES) // 32, 'block count overflow')
    _need(isinstance(minimum_generation, int) and minimum_generation > 0 and
          count >= 0, 'minimum generation must be positive')
    volume_uuid = header[40:56]
    image_sha = header[56:88]
    table_sha = header[88:120]
    key_sha = header[120:152]
    generation, = struct.unpack_from('<Q', header, 152)
    _need(generation >= minimum_generation, 'stale manifest generation')
    _need(_sha256(anchor) == key_sha, 'anchor does not match trusted key digest')
    return header, blob, image_bytes, count, generation, volume_uuid, image_sha, table_sha


def open_header(envelope, anchor, minimum_generation):
    """vr_open_header: authenticate the 544-byte signed header only (no hash table)."""
    anchor = _check_anchor(anchor)
    envelope = bytes(envelope)
    _need(len(envelope) == HEADER_BYTES + SIGNATURE_BYTES, 'header-only envelope must be exactly 544 bytes')
    header, _, image_bytes, count, generation, uuid, image_sha, table_sha = _parse_header(
        envelope, anchor, minimum_generation)
    if not _rsa_verify(anchor, header, envelope[HEADER_BYTES:HEADER_BYTES + SIGNATURE_BYTES]):
        raise OwnerAuthError('manifest signature mismatch')
    return View(None, image_bytes, count, generation, uuid, image_sha, True)


def open_manifest(envelope, anchor, minimum_generation):
    """vr_open: authenticate the full signed envelope including the block hash table."""
    anchor = _check_anchor(anchor)
    envelope = bytes(envelope)
    _need(len(envelope) >= HEADER_BYTES + SIGNATURE_BYTES, 'truncated manifest')
    header, _, image_bytes, count, generation, uuid, image_sha, table_sha = _parse_header(
        envelope, anchor, minimum_generation)
    _need(len(envelope) == HEADER_BYTES + SIGNATURE_BYTES + count * 32, 'manifest length mismatch')
    if not _rsa_verify(anchor, header, envelope[HEADER_BYTES:HEADER_BYTES + SIGNATURE_BYTES]):
        raise OwnerAuthError('manifest signature mismatch')
    hashes = envelope[HEADER_BYTES + SIGNATURE_BYTES:]
    _need(_sha256(hashes) == table_sha, 'hash table digest mismatch')
    return View(hashes, image_bytes, count, generation, uuid, image_sha, False)


def make_manifest(image, private_key, volume_uuid, generation):
    """Test/owner tooling: sign a complete image's ordered block digests (owner key).

    Mirrors VerifiedRoot tools/manifest.py. Local keys used here are test-only
    unless an owner deliberately provisions one; this is owner-domain trust, not
    Apple personalization.
    """
    _require_crypto()
    _need(rsa is not None and isinstance(private_key, rsa.RSAPrivateKey) and
          private_key.key_size == 3072, 'require an RSA-3072 private key')
    _need(isinstance(generation, int) and generation > 0, 'generation must be positive')
    image = bytes(image)
    _need(len(image) > 0, 'empty image')
    volume_uuid = UUID(volume_uuid) if not isinstance(volume_uuid, UUID) else volume_uuid
    count = (len(image) + BLOCK_BYTES - 1) // BLOCK_BYTES
    image_hash = hashlib.sha256()
    table_hash = hashlib.sha256()
    table = bytearray()
    for offset in range(0, len(image), BLOCK_BYTES):
        block = image[offset:offset + BLOCK_BYTES]
        digest = _sha256(block)
        image_hash.update(block)
        table_hash.update(digest)
        table += digest
    anchor = anchor_from_public_key(private_key.public_key())
    header = struct.pack('<8s4I2Q16s32s32s32sQ', MAGIC, 1, HEADER_BYTES, BLOCK_BYTES, 0,
                         len(image), count, volume_uuid.bytes, image_hash.digest(),
                         table_hash.digest(), _sha256(anchor), generation)
    signature = private_key.sign(header, padding.PKCS1v15(), hashes.SHA256())
    _need(len(signature) == SIGNATURE_BYTES, 'unexpected signature size')
    return header + signature + bytes(table), anchor


def owner_boot_set_digest(role_digests):
    """SHA-384 owner-domain boot-set digest published as the owner manifest hash.

    role_digests: sequence of (role_byte, manifest_sha384_bytes) in the order the
    kernel consumes them: (1, sha384(os manifest.bin)), (2, sha384(systemos manifest.bin)).
    Matches sheng's domain || role || digest || role || digest construction.
    """
    _need(len(role_digests) >= 1, 'at least one role digest is required')
    context = hashlib.sha384()
    context.update(OWNER_DOMAIN)
    seen = set()
    for role, digest in role_digests:
        _need(isinstance(role, int) and 1 <= role <= 2 and role not in seen, 'invalid or duplicate owner role')
        _need(isinstance(digest, (bytes, bytearray)) and len(digest) == 48, 'role digest must be SHA-384')
        seen.add(role)
        context.update(bytes([role]))
        context.update(bytes(digest))
    return context.digest()



# ---------------------------------------------------------------------------
# Publication model of sheng's native_owner_publish_boot_manifest()
# (offline-owner-boot-manifest.patch). It decides whether an owner-domain boot
# manifest may be published into /chosen and refuses to overwrite anything that
# already claims the Apple identity. Nothing here writes to a live device tree.
# ---------------------------------------------------------------------------
PUBLISH_OK = 0
PUBLISH_BAD_INPUT = 1
PUBLISH_MISSING_NODE = 2
PUBLISH_CONFLICT = 3
PUBLISH_READBACK_FAILED = 4


def publish_owner_boot_manifest(properties, root_device, root_uuid, root_envelope,
                                cache_device, cache_uuid, cache_envelope, anchor,
                                minimum_generation):
    """Model sheng's owner boot-set publication into a /chosen-like property map.

    *properties* is a mapping name -> bytes (the chosen node). Returns
    (status, new_properties_or_None, digest_or_None). The input mapping is not
    modified. On success the returned mapping carries both
    ``boot-manifest-hash`` (48 bytes) and ``owner-boot-manifest-domain``
    (the domain string including its trailing NUL, as OSData::withBytes(domain,
    sizeof(domain)) does).
    """
    result = dict(properties)
    if 'boot-manifest-hash' in result or 'owner-boot-manifest-domain' in result:
        return PUBLISH_CONFLICT, None, None
    if root_device is None or cache_device is None or root_device == cache_device:
        return PUBLISH_BAD_INPUT, None, None
    try:
        root_view = open_manifest(root_envelope, anchor, minimum_generation)
        cache_view = open_manifest(cache_envelope, anchor, minimum_generation)
        if root_view.volume_uuid != UUID(str(root_uuid)).bytes:
            return PUBLISH_BAD_INPUT, None, None
        if cache_view.volume_uuid != UUID(str(cache_uuid)).bytes:
            return PUBLISH_BAD_INPUT, None, None
    except (OwnerAuthError, ValueError, TypeError):
        return PUBLISH_BAD_INPUT, None, None
    digest = owner_boot_set_digest([
        (ROLE_OS, hashlib.sha384(bytes(root_envelope)).digest()),
        (ROLE_SYSTEMOS, hashlib.sha384(bytes(cache_envelope)).digest())])
    result['boot-manifest-hash'] = digest
    result['owner-boot-manifest-domain'] = OWNER_DOMAIN
    # Read-back must return exactly the value just published.
    if result.get('boot-manifest-hash') != digest or result.get('owner-boot-manifest-domain') != OWNER_DOMAIN:
        return PUBLISH_READBACK_FAILED, None, None
    return PUBLISH_OK, result, digest

# Pinned in UniXNU-sheng scripts/check-owner-boot-manifest-checkpoints.py.
SHENG_GOLDEN_DIGEST = '4787d7d9d6900c21e7fdd7b2192a932648aa024d158d1e0250c15a29d710ff7eca70dad2819ede499301dec31d10ba61'
SHENG_GOLDEN_MANIFEST_SHA384 = {
    1: 'fd86b95b7033e352843f98d1204ade29459bf608a7e1ccb1a9b04ac93533292eb39de7c334ebe98b43d0db470fa16e77',
    2: '13148bb42c8ce4b56d835d89f91a4cea1ac0482111dc34a00cfddfee36037ce504923baae4bae2bae6da7d8229c53e54',
}
