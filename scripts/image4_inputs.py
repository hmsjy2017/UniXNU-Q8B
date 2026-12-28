"""Offline 26C5035r ticket comparison. Never publish an identity to the guest."""
from contextlib import redirect_stdout
import hashlib
import json
from pathlib import Path
import plistlib
import sys
import tomllib
from types import SimpleNamespace

from ci_usb import ROOT, require, sha
from prelink import CACHE_SHA, PROFILE
from restore_probe import STATIC_SHA
from report import decode, root_policy

BUILD = '26C5035r'
LOCAL = ROOT/'out/ipsw'/BUILD
KERNEL = ROOT/'out/v07/ipsw'/BUILD
RESTORE = ROOT/'out/v09/beta4/ipsw'/BUILD
MANIFEST = '58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a'
# Fixed DER slices only for these exact ticket and kernel bytes. Offsets are
# signed SET end, leaf certificate start, root offset and root length.
TICKETS = {
    'apticket': ('7b7455593e90d029dff3c4ea25533cc58adc693b3a3f1e07f74cfac32c883928',
                 6029, 6549, 5140184, 1382,
                 'ef4e4b368694cce627aeccdb55486e4f9603e52492377da80aae9011e96bcff6'),
    'cryptex1': ('6ee8bbefcd324cef22dc6ff11f3dbba56e8e08cdb40b0eaeae4b179451b53a09',
                 1106, 1626, 5111240, 1404,
                 '90816069386977fdd0877f76492fedc1a9437862cea0a37c9cd94071716c73b7'),
}
# Offsets of SHA-384 DGST values inside the two pinned MANB sets.
COMPONENTS = {
    'apticket': [('BaseSystemVolume', 'csys', 1406, LOCAL), ('DeviceTree', 'dtre', 1680, LOCAL),
                 ('SystemVolume', 'isys', 3324, LOCAL), ('KernelCache', 'krnl', 3461, KERNEL),
                 ('StaticTrustCache', 'trst', 5653, RESTORE)],
    'cryptex1': [('Cryptex1,AppVolume', 'casy', 484, LOCAL),
                 ('Cryptex1,SystemVolume', 'cssy', 812, LOCAL),
                 ('Cryptex1,SystemTrustCache', 'trcs', 1058, RESTORE)],
}


def pinned(data, digest, label):
    require(hashlib.sha256(data).hexdigest() == digest, 'unexpected '+label)
    return data


def fetch_inputs(up):
    """Use the pinned UniXNU IPSW reader only on explicit request."""
    sys.path.insert(0, str(up/'scripts'))
    from unixnu.ipsw import Ipsw
    from unixnu.util import Error
    profile = tomllib.loads((up/'profiles/os'/PROFILE/'profile.toml').read_text(encoding='utf8'))
    spec = profile['ipsw']
    require(spec['build'] == BUILD and spec['url'].startswith('https://updates.cdn-apple.com/'),
            'unexpected IPSW profile')
    try:
        ipsw = Ipsw(SimpleNamespace(board=profile, out_root=ROOT/'out'), spec['url'])
    except Error as exc:
        raise ValueError(str(exc)) from exc
    LOCAL.mkdir(parents=True, exist_ok=True)
    with ipsw.zip as archive:
        items = [('BuildManifest.plist', 'BuildManifest.plist', MANIFEST)]
        for name, prefix in [('apticket', ''), ('cryptex1', 'cryptex1/')]:
            member = f'Firmware/Manifests/restore/{prefix}macOS Customer/apticket.k114cap.im4m'
            items.append((name+'.im4m', member, TICKETS[name][0]))
        for filename, member, digest in items:
            path = LOCAL/filename
            if not path.exists():
                data = pinned(archive.read(member), digest, filename)
                with path.open('xb') as target:
                    target.write(data)
            require(sha(path) == digest, 'unexpected cached '+filename)
        for components in COMPONENTS.values():
            for name, _, _, folder in components:
                if folder == LOCAL and not (LOCAL/Path(ipsw.member(name)).name).exists():
                    ipsw.extract(name)


def verify_ticket(name, data, kernel):
    digest, end, leaf, start, size, root_pin = TICKETS[name]
    pinned(data, digest, name)
    root = pinned(kernel[start:start+size], root_pin, 'reference root')
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise ValueError('ticket audit requires cryptography >= 40') from exc
    # Only signature relationships. No X.509 validity, Image4 policy or
    # personalization decision is made by this offline comparison.
    cert = x509.load_der_x509_certificate(data[leaf:])
    try:
        cert.verify_directly_issued_by(x509.load_der_x509_certificate(root))
        cert.public_key().verify(data[end+4:leaf-4], data[13:end], padding.PKCS1v15(), hashes.SHA384())
    except InvalidSignature as exc:
        raise ValueError('invalid '+name+' signature') from exc
    return data[:end]


def check_digest(body, tag, offset, digest, path):
    require(len(digest) == 48 and offset >= 25 and body[offset-25:offset-19] == b'\x16\x04'+tag.encode() and
            body[offset-6:offset] == b'DGST\x04\x30' and body[offset:offset+48] == digest,
            'unexpected signed DGST for '+tag)
    with path.open('rb') as f:
        require(hashlib.file_digest(f, 'sha384').digest() == digest, 'wrong original '+tag)


def candidate_digest(candidate):
    meta = json.loads((candidate/'build.json').read_bytes())
    actual = sha(candidate/'kernel.macho')
    require(meta['mode'] == 'prelinked' and meta['inputs']['kernelcache_sha256'] == CACHE_SHA and
            meta['sha256'] == actual and meta['page_size'] == 16384 and actual != CACHE_SHA,
            'expected a distinct Q8B collection built from the reference kernel')
    return actual


def audit(candidate, fetch_from=None):
    actual = candidate_digest(candidate)
    if fetch_from is not None:
        with redirect_stdout(sys.stderr):
            try:
                fetch_inputs(fetch_from)
            except ImportError as exc:
                raise ValueError('missing UniXNU IPSW reader, check UNIXNU') from exc
    manifest = plistlib.loads(pinned((LOCAL/'BuildManifest.plist').read_bytes(), MANIFEST, 'BuildManifest'))
    matches = [item for item in manifest['BuildIdentities']
               if item['Info']['DeviceClass'] == 'k114cap' and item['Info']['Variant'] == 'macOS Customer']
    require(len(matches) == 1 and manifest['ProductBuildVersion'] == BUILD, 'wrong customer identity')
    components = matches[0]['Manifest']
    kernel = pinned((KERNEL/'kernelcache.decompressed').read_bytes(), CACHE_SHA, 'reference kernel')
    report = {}
    for name, records in COMPONENTS.items():
        body = verify_ticket(name, (LOCAL/(name+'.im4m')).read_bytes(), kernel)
        tags = []
        for component, tag, offset, folder in records:
            entry = components[component]
            path = folder/Path(entry['Info']['Path']).name
            check_digest(body, tag, offset, entry['Digest'], path)
            tags.append(tag)
        report[name] = dict(issuer_signature=True, set_signature=True, original_digests=tags)
    # Compare at the decompressed collection level, never the IM4P vs Mach-O.
    payloads = ROOT/'out/v09/beta5/usb/EFI/UniXNU/Payloads'
    require(sha(payloads/'kernel.macho.trustcache') == STATIC_SHA, 'wrong beta.5 trust cache')
    archived = (payloads/'kernel.macho.adt').read_bytes()
    adt = hashlib.sha256(archived).hexdigest()
    require(adt == '2fc5bd986ddecb8147caae2c4331a0e10542b8eaa36afc578b9c21cd9101fe04',
            'wrong Q8B beta.5 ADT')
    flag = int.from_bytes(decode(archived)['chosen']['asmb']['lp-sip1'], 'little')
    proxy = decode(archived)['chosen']['nvram-proxy-data']
    pinned(proxy, '3c6e675b2f28d917c292a325131c6c868d6ddb82ed8a74fd90c607cdb7fb3525', 'empty CHRP bank')
    strict = root_policy(archived, archived=True)
    return dict(build=BUILD, archived_lp_sip1=flag,
                strict_lp_sip1=int.from_bytes(decode(strict)['chosen']['asmb']['lp-sip1'], 'little'),
                strict_adt_before_relocation_sha256=hashlib.sha256(strict).hexdigest(),
                empty_nvram_proxy_bytes=len(proxy), identity='k114cap / macOS Customer', tickets=report,
                reference_collection_sha256=CACHE_SHA, candidate_sha256=actual,
                beta5_adt_sha256=adt, original_collection_match=False, image4_policy_evaluated=False,
                boot_authenticated=False, handoff_written=False)
