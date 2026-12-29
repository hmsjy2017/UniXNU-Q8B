"""Read-only comparison with the pinned sheng VerifiedRoot volume policies.

These reference signatures do not authorize Q8B hardware or its boot files.
"""
from hashlib import sha256
import struct
import tomllib
from uuid import UUID

from ci_usb import require
import references

PROFILE = 'macos-27.3-26C5035r'
PROFILE_SHA = '6b1c6b053d768fb5a7d992f713fe115195f7d6cc4eb6bb922802fe423bfbbe80'
REFERENCE_KEY_SHA = '896b32469a0214eae0b6384e100a6f9734503dce6816371988d02f2690dfe4fd'
HEADER = struct.Struct('<8s4I2Q16s32s32s32sQ')
BLOCK = 4096
ALIGN = 1 << 20
ROLES = ('OS', 'SystemOS', 'App')


def verify_header(blob, key, key_pin, expected_uuid, expected_sha, min_generation=1):
    """Check a standalone signed header, never a host report or a supplied hash table."""
    require(len(blob) == HEADER.size + 384, 'expected one 544-byte VROOT01 header')
    header = blob[:HEADER.size]
    magic, version, size, block, flags, length, count, identity, image, table, anchor, generation = HEADER.unpack(header)
    require((magic, version, size, block, flags) == (b'VROOT01\0', 1, 160, BLOCK, 0)
            and length > 0 and count == (length + BLOCK - 1)//BLOCK
            and generation >= min_generation > 0, 'invalid header geometry or generation')
    require(len(key) == 395 and key.startswith(b'VROOTKEY') and key[8] & 128 and key[391] & 1
            and key[392:] == b'\x01\x00\x01' and sha256(key).digest() == anchor
            and anchor.hex() == key_pin, 'wrong reference public key')
    try:
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise ValueError('volume signature check requires cryptography, see evidence/Q8B-ignition.md') from exc
    public = rsa.RSAPublicNumbers(65537, int.from_bytes(key[8:392], 'big')).public_key()
    try:
        public.verify(blob[HEADER.size:], header, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise ValueError('invalid volume policy signature') from exc
    require(identity == UUID(expected_uuid).bytes and image.hex() == expected_sha,
            'wrong volume UUID or profile image digest')
    return dict(signature_verified=True, generation=generation, volume_uuid=expected_uuid,
                image_bytes=length, blocks=count, image_sha256=image.hex(), table_sha256=table.hex())


def check_media(path, policy):
    """Stream exact logical volume bytes, comparing both signed digests."""
    length = policy['image_bytes']
    require(path.is_file() and path.stat().st_size == length, 'wrong logical image size')
    with path.open('rb') as f:
        check_window(f, policy)
        require(not f.read(1), 'volume size changed')


def check_window(f, policy):
    image, table = sha256(), sha256()
    length = policy['image_bytes']
    remaining = length
    while remaining:
        chunk = f.read(min(remaining, 1 << 20))
        require(len(chunk) == min(remaining, 1 << 20), 'short volume read')
        image.update(chunk)
        view = memoryview(chunk)
        for offset in range(0, len(chunk), BLOCK):
            table.update(sha256(view[offset:offset+BLOCK]).digest())
        remaining -= len(chunk)
    require(image.hexdigest() == policy['image_sha256'], 'wrong logical image digest')
    require(table.hexdigest() == policy['table_sha256'], 'wrong block table digest')


def check_userdata(path, policies):
    """Read the SHNGROOT layout from a file. Never mount or deploy its contents."""
    require(path.is_file(), 'expected a regular userdata image')
    with path.open('rb') as f:
        header = f.read(BLOCK)
        require(len(header) == BLOCK and sha256(header[:-32]).digest() == header[-32:],
                'invalid SHNGROOT header checksum')
        magic, version, count, total = struct.unpack_from('<8sIIQ', header)
        require(magic == b'SHNGROOT' and version in (1, 2) and 2 <= count <= 8
                and total == path.stat().st_size, 'invalid SHNGROOT layout')
        entries = {}
        end = ALIGN
        tables = set()
        for i in range(count):
            raw, start, size, block, flags, digest, reserved = struct.unpack_from(
                '<32sQQII32s40s', header, 24 + i * 128)
            name = raw.rstrip(b'\0').decode('ascii')
            role = name.removesuffix('.vroot')
            require(role in policies and name not in entries and reserved == bytes(40)
                    and start == end and start + size <= total,
                    'unknown, duplicate or overlapping userdata entry')
            policy = policies[role]
            if role == name:
                require(not tables, 'unexpected window after data objects')
                require((block, flags, size, digest.hex()) == (512, 1, policy['image_bytes'], policy['image_sha256']),
                        'wrong signed image descriptor '+role)
            else:
                tables.add(role)
                require(role in entries and version == 2 and (block, flags, size, digest.hex()) ==
                        (BLOCK, 3, 32 * policy['blocks'], policy['table_sha256']),
                        'wrong signed block table descriptor '+role)
            entries[name] = (start, size)
            end = start + (size + ALIGN - 1) // ALIGN * ALIGN
        require(end == total and not any(header[24 + count * 128:-32]), 'noncanonical SHNGROOT size or header')
        require(version == (2 if tables else 1), 'wrong SHNGROOT version for data objects')
        require({'OS', 'SystemOS'} <= entries.keys(), 'incomplete OS/SystemOS pair')
        for name, (start, size) in entries.items():
            f.seek(start)
            if name in policies:
                check_window(f, policies[name])
            else:
                digest = sha256()
                while size:
                    part = f.read(min(size, 1 << 20))
                    require(part, 'short block table read')
                    digest.update(part)
                    size -= len(part)
                require(digest.hexdigest() == policies[name.removesuffix('.vroot')]['table_sha256'], 'wrong stored table '+name)
        require(f.seek(0, 2) == total, 'userdata size changed')
    return set(entries)


def compare(upstream, media, userdata=None):
    sheng = references.load()['projects']['sheng']
    require(references.checkout(sheng, [], True)['state'] == 'matched', 'need a clean pinned sheng reference')
    path = references.LIBRARY/'UniXNU-sheng/scripts/policies'/PROFILE
    data = (upstream/'profiles/os'/PROFILE/'profile.toml').read_bytes().replace(b'\r\n', b'\n')
    require(sha256(data).hexdigest() == PROFILE_SHA, 'unexpected 26C5035r profile')
    root = tomllib.loads(data.decode())['root']
    volumes = {}
    for role in ROLES:
        folder = path/role
        try:
            policy = verify_header((folder/'manifest.header.bin').read_bytes(),
                                   (folder/'trusted-key.bin').read_bytes(), REFERENCE_KEY_SHA,
                                   root[role.lower()+'_volume_uuid'], root[role.lower()+'_image_sha256'])
        except ValueError as exc:
            raise ValueError(f'{role}: {exc}') from exc
        policy.update(media_verified=False, stored_table_verified=False)
        volumes[role] = policy
    require(len({p['volume_uuid'] for p in volumes.values()}) == len(ROLES), 'duplicate volume identity')
    if userdata is not None:
        require(not any(media.values()), 'choose userdata or individual images')
        entries = check_userdata(userdata, volumes)
        for role, policy in volumes.items():
            policy.update(media_verified=role in entries, stored_table_verified=role+'.vroot' in entries)
    for role, image in media.items():
        if image is not None:
            try:
                check_media(image, volumes[role])
            except ValueError as exc:
                raise ValueError(f'{role}: {exc}') from exc
            volumes[role]['media_verified'] = True
    return dict(reference_revision=sheng['revision'], reference_headers=volumes,
                missing_media=[r for r in ROLES if not volumes[r]['media_verified']],
                os_systemos_tables_verified=all(volumes[r]['stored_table_verified'] for r in ('OS', 'SystemOS')),
                os_systemos_verified=all(volumes[r]['media_verified'] for r in ('OS', 'SystemOS')),
                boot_authenticated=False, handoff_written=False)
