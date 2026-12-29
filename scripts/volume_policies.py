"""Read-only comparison with the pinned sheng VerifiedRoot volume policies.

These reference signatures do not authorize Q8B hardware or its boot files.
"""
from hashlib import sha256, sha384
from pathlib import Path
import shutil
import sys
import time
import tempfile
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


def measured_reads(source, length, label):
    remaining = length
    start = last = time.monotonic()
    while remaining:
        size = min(remaining, 1 << 20)
        part = source.read(size)
        require(len(part) == size, 'short volume read')
        remaining -= size
        yield part
        if label:
            now = time.monotonic()
            if not remaining or now-last >= 2:
                done = length-remaining
                rate = done / max(now-start, 1e-6)
                print(f'{label} {100*done/length:.1f}%  {done}/{length} bytes  '
                      f'{rate/1e6:.1f} MB/s  ETA {remaining/rate:.0f}s', file=sys.stderr, flush=True)
                last = now


def check_media(path, policy, *, expected_root=None, manifest_digest=None, label=None):
    """Stream exact logical volume bytes, comparing both signed digests."""
    length = policy['image_bytes']
    require(path.is_file() and path.stat().st_size == length, 'wrong logical image size')
    with path.open('rb') as f:
        check_window(f, policy, manifest_digest, label=label)
        require(not f.read(1), 'volume size changed')
        if expected_root is not None:
            from apfs_seal import check_apfs
            return check_apfs(f, length, policy['volume_uuid'], expected_root)


def check_window(f, policy, manifest_digest=None, *, copy_to=None, table_to=None, label=None):
    original = sha384() if manifest_digest is not None else None
    image, table = sha256(), sha256()
    for chunk in measured_reads(f, policy['image_bytes'], label):
        image.update(chunk)
        if original is not None:
            original.update(chunk)
        view = memoryview(chunk)
        hashes = b''.join(sha256(view[offset:offset+BLOCK]).digest() for offset in range(0, len(chunk), BLOCK))
        table.update(hashes)
        if copy_to is not None:
            copy_to.write(chunk)
            table_to.write(hashes)
    if original is not None:
        require(original.digest() == manifest_digest, 'wrong BuildManifest logical image digest')
    require(image.hexdigest() == policy['image_sha256'], 'wrong logical image digest')
    require(table.hexdigest() == policy['table_sha256'], 'wrong block table digest')


def check_userdata(path, policies, progress=False):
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
                check_window(f, policies[name], label='read '+name if progress else None)
            else:
                digest = sha256()
                for part in measured_reads(f, size, 'read '+name if progress else None):
                    digest.update(part)
                require(digest.hexdigest() == policies[name.removesuffix('.vroot')]['table_sha256'], 'wrong stored table '+name)
        require(f.seek(0, 2) == total, 'userdata size changed')
    return set(entries)


def roundtrip(directory, media, policies, progress=False):
    """Exercise the canonical v2 layout in a temporary regular file, never a device."""
    roles = [role for role in ROLES if media.get(role) is not None]
    require({'OS', 'SystemOS'} <= set(roles) and directory.is_dir(),
            'roundtrip needs a scratch directory and both OS and SystemOS images')
    header = bytearray(BLOCK)
    cursor = ALIGN
    entries = {}
    for suffix in ('', '.vroot'):
        for role in roles:
            policy = policies[role]
            name = role + suffix
            if suffix:
                length, block, flags, digest = 32*policy['blocks'], BLOCK, 3, policy['table_sha256']
            else:
                length, block, flags, digest = policy['image_bytes'], 512, 1, policy['image_sha256']
                require(media[role].is_file() and media[role].stat().st_size == length,
                        'wrong logical image size ' + role)
            struct.pack_into('<32sQQII32s', header, 24 + len(entries)*128, name.encode(),
                             cursor, length, block, flags, bytes.fromhex(digest))
            entries[name] = cursor
            cursor += (length + ALIGN - 1) // ALIGN * ALIGN
    require(shutil.disk_usage(directory).free > cursor + (1 << 30), 'insufficient scratch space')
    struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', 2, len(entries), cursor)
    header[-32:] = sha256(header[:-32]).digest()
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp)/'roundtrip.img'
        with path.open('xb') as out:
            out.truncate(cursor)
            out.write(header)
            for role in roles:
                out.seek(entries[role])
                with media[role].open('rb') as src, tempfile.TemporaryFile(dir=tmp) as table:
                    check_window(src, policies[role], copy_to=out, table_to=table,
                                 label='assemble '+role if progress else None)
                    require(not src.read(1), 'image size changed')
                    out.seek(entries[role+'.vroot'])
                    table.seek(0)
                    shutil.copyfileobj(table, out)
        require(check_userdata(path, policies, progress) == set(entries), 'incomplete roundtrip')
    return dict(layout='SHNGROOT v2', image_bytes=cursor, offsets=entries,
                header_sha256=sha256(header).hexdigest(), stored_tables_verified=roles,
                temporary_image_removed=True, guest_tested=False)


def compare(upstream, media, userdata=None, *, seals=False, scratch=None, progress=False):
    if scratch is not None:
        require(not seals and userdata is None, 'choose either roundtrip, seals or userdata')
    if seals:
        require(userdata is None and any(media.values()), 'seals requires individual logical images')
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
    if scratch is not None:
        evidence = roundtrip(scratch, media, volumes, progress)
        return dict(reference_revision=sheng['revision'], roundtrip=evidence, os_systemos_verified=True,
                    os_systemos_tables_verified=True, image4_policy_evaluated=False,
                    boot_authenticated=False, handoff_written=False)
    if userdata is not None:
        require(not any(media.values()), 'choose userdata or individual images')
        entries = check_userdata(userdata, volumes, progress)
        for role, policy in volumes.items():
            policy.update(media_verified=role in entries, stored_table_verified=role+'.vroot' in entries)
    if seals:
        import apfs_seal
        from image4_inputs import original_tickets, LOCAL
        components, tickets = original_tickets(canonical=media.get('OS') is not None)
    for role, image in media.items():
        if image is not None:
            try:
                policy = volumes[role]
                label = 'verify '+role if progress else None
                if seals:
                    ticket, component, tag = {
                        'OS': ('apticket', 'SystemVolume', 'isys'),
                        'SystemOS': ('cryptex1', 'Cryptex1,SystemVolume', 'cssy'),
                        'App': ('cryptex1', 'Cryptex1,AppVolume', 'casy'),
                    }[role]
                    require(tag in tickets[ticket]['original_digests'], 'missing signed root component')
                    entry = components[component]
                    path = LOCAL / Path(entry['Info']['Path']).name
                    expected = apfs_seal.root_digest(path, tag, entry['Digest'])
                    name = {'OS': 'OS', 'SystemOS': 'Cryptex1,SystemOS', 'App': 'Cryptex1,AppOS'}[role]
                    digest = components[name]['Digest']
                    tree = check_media(image, policy, expected_root=expected, manifest_digest=digest, label=label)
                    policy.update(build_manifest_sha384=digest.hex(), apfs=dict(ticket=ticket, component=tag, **tree))
                else:
                    check_media(image, policy, label=label)
            except ValueError as exc:
                raise ValueError(f'{role}: {exc}') from exc
            volumes[role]['media_verified'] = True
    result = dict(reference_revision=sheng['revision'], reference_headers=volumes,
                missing_media=[r for r in ROLES if not volumes[r]['media_verified']],
                os_systemos_tables_verified=all(volumes[r]['stored_table_verified'] for r in ('OS', 'SystemOS')),
                os_systemos_verified=all(volumes[r]['media_verified'] for r in ('OS', 'SystemOS')),
                image4_policy_evaluated=False, boot_authenticated=False, handoff_written=False)
    if seals:
        result['tickets'] = tickets
        missing = [r for r, p in volumes.items() if p['media_verified'] and not p['apfs']['metadata_tree_verified']]
        result['unsealed_media'] = missing
        if missing:
            result.update(ok=False, error='no APFS seal in selected volume: ' + ', '.join(missing))
    return result
