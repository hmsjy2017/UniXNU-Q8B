#!/usr/bin/env python3
"""Compare boot-authentication architectures of the pinned references with Q8B.

Read-only. It does not modify any ADT, kernel, package or reference checkout and
never writes identity or authorization into a boot input.  Output is a compact
JSON (or text) report made only of facts read from the pinned repositories and
the Q8B ADT supplied on the command line.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ADT = ROOT / 'out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.adt'

# Reference revisions pinned by references.toml and the companion pins.
PINS = {
    'sheng': ('out/references/UniXNU-sheng', '68e4e530477c6629341bcb4603cd3306bd337d9f'),
    'sheng_core': ('out/references/UniXNU-sheng-core', '45d3308c932cc32ee3b604900ed4e347a4ba59d1'),
    'forsheng': ('out/references/macOS-ForSheng', 'ca57db73c066162323e77156a9f0f1d72b1de4ff'),
    'verified_root': ('out/references/VerifiedRoot', '974f043d0c71ba2e60331483a41c6c6d35274ee3'),
}

# Facts read from the pinned trees (file paths are checked below when refs exist).
SCHEMES = {
    'uixnu_sheng': {
        'project': 'UniXNU/UniXNU-sheng @ 68e4e53 with UniXNU @ 45d3308 (pinned in out/v07/sc8280xp-radxa-dragon-q8b.dts companion pins)',
        'target': 'SM8550 / Xiaomi Pad 6S Pro, iPadOS 27.0.1 24A446 / macOS 27.3 profile, 16 KiB CPU pages',
        'components': ['VerifiedRoot kit (authenticated block reads)',
                       'NativeUfs / RamBlock / VirtioMmioBlock verified transports',
                       'owner patches: offline-owner-root-binding-audit, -root-crypto-probe, '
                       '-boot-manifest, -cache-carrier, -systemos-mount'],
        'trust_source': 'OWNER key (explicit, out-of-band). VerifiedRoot VROOT01 headers RSA-3072/SHA-256 '
                        'signed over ordered 4 KiB block SHA-256 digests; no Apple personalization in the owner policy.',
        'what_is_authenticated': ['OS root volume image (owner policy, whole-image + every consumed block)',
                                  'SystemOS cryptex volume image (separate owner policy under the same anchor)',
                                  'actual mounted read-only media identity (device matches signed volume UUID)'],
        'handoff_mechanism': 'In load_init_program: native_owner_cache_prepare mounts the verified read-only '
                             'SystemOS; native_owner_publish_boot_manifest computes SHA-384 over '
                             '"VerifiedRoot.OwnerBootSet.v1\\0" + role(1)+sha384(os manifest.bin) + '
                             'role(2)+sha384(systemos manifest.bin) and sets /chosen/boot-manifest-hash plus '
                             '/chosen/owner-boot-manifest-domain; existing properties refuse publication (status 3).',
        'ignition_effect': 'On success sets dyld flag bit 3 (skipIgnition) and publishes it to the commpage; '
                           'original Image4 is still loaded and AMFI still checks signatures/code pages. '
                           'The pinned patches do not show any Image4 magazine bypass.',
        'requires': ['real read-only block devices carrying the signed images (two distinct device numbers)',
                     'owner-root policy bundle loaded into the kernel and anchored by an independent key',
                     'VerifiedRoot policy verification integrated into the storage driver reads',
                     'Apple Image4 startup satisfied before first manifest query (not shown by these patches)'],
        'evidence': ['out/references/UniXNU-sheng/board.toml (components include VerifiedRoot, SoftwareAES)',
                     'out/references/UniXNU-sheng-core/patches/xnu-12377/offline-owner-boot-manifest.patch',
                     'out/references/UniXNU-sheng-core/patches/xnu-12377/offline-owner-systemos-mount.patch',
                     'out/references/VerifiedRoot/include/verified_root.h',
                     'out/UniXNU/scripts/check-owner-boot-manifest-checkpoints.py'],
    },
    'macos_forsheng': {
        'project': 'CrossDarwin/macOS-ForSheng @ ca57db7 (macOS 26.5 / 25F71, XNU 12377.121.6, 16 KiB)',
        'target': 'SM8550 / sheng (same SoC as UniXNU-sheng), aimed at recovering Apple Recovery.',
        'components': ['prelinked real AppleImage4 / AMFI / corecrypto components from a paired 25F71 BootKC',
                       'native 16 KiB MMU, PAC key setup, 6-component security init order',
                       '90+ platform patches (UFS read-only root, recovery ISC overlay, log, display)'],
        'trust_source': 'APPLE components and signatures. Boot-time recovery root is an original Apple-signed '
                        'image (BaseSystem/ISC roles); no owner-key VROOT policy is part of this tree.',
        'what_is_authenticated': ['code pages via original AMFI/trust cache and signature validation',
                                  'Apple corecrypto POST and Image4/AMFI interface registration',
                                  'root/recovery images are original Apple material mounted read-only'],
        'handoff_mechanism': 'Apple stock handoff: real Image4 start, then dyld; for QEMU/development runs a '
                             'guarded skip-ignition boot arg is used (not a hardware claim).',
        'ignition_effect': 'Image4 is real; development no-ignition only for the QEMU/dev root, never as an '
                           'Apple personalization substitute.',
        'requires': ['Apple-paired BootKC components and original signed recovery images for that board/version',
                     'hardware-specific drivers (UFS, display) and matching DT'],
        'evidence': ['out/references/macOS-ForSheng/docs/macos26-security.md',
                     'out/references/macOS-ForSheng/docs/status.md',
                     'out/references/macOS-ForSheng/platform/sheng/macos26/patches/0048-qemu-development-dyld-ignition.patch'],
    },
    'q8b': {
        'project': 'UniXNU-Q8B @ port/q8b-kernel, SC8280XP / Radxa Dragon Q8B, macOS 27.3 26C5035r, 16 KiB',
        'target': 'Q8B physical board; QEMU direct boot and beta.6 diagnostics.',
        'components': ['prelinked 26C5035r AppleImage4/AMFI/corecrypto as signed components',
                       'SoftwareAES (software-key only) late provider',
                       'md0 APFS RAM disk 60/62/63 files; no persistent storage driver'],
        'trust_source': 'APPLE IM4M personalization expected by the original Image4 startup path. '
                        'No owner policy / VerifiedRoot present in the Q8B tree.',
        'what_is_authenticated': ['early code pages via official v2 StaticTrustCache (10/120 slices)',
                                  'AMFI/Image4 interfaces registered; execution policy tested in QEMU',
                                  'Image4 magazine not initialized: error 7 (missing pre-first-query input)'],
        'handoff_mechanism': 'Apple stock path. On QEMU, adding the original 26C5035r macOS Customer IM4M '
                             'SHA-384 as boot-manifest-hash passes the first magazine read but then the '
                             'entangle path needs selector 0x8a4 from IOAESAccelerator and SoftwareAES refuses.',
        'ignition_effect': 'No skipIgnition. Image4 completion never observed; ignition_blob never returns.',
        'requires': ['a trusted handoff covering the actual relinked kernel, ADT and boot volume before first query',
                     'a trusted service or supported path for selector 0x8a4 (not available in Q8B)',
                     'an installed same-version sealed system volume (only restore media cached)'],
        'evidence': ['evidence/Q8B-ignition.md', 'evidence/Q8B-nonce-contract.md',
                     'evidence/Q8B-installed-volume.md', 'evidence/Q8B-runtime-linux-20261229.md'],
    },
}

# Markers proving the pinned reference sources actually contain the cited code.
REFERENCE_MARKERS = [
    ('sheng', 'board.toml', ['"VerifiedRoot"', '"SoftwareAES"']),
    ('sheng_core', 'patches/xnu-12377/offline-owner-boot-manifest.patch',
     ['VerifiedRoot.OwnerBootSet.v1', 'owner-boot-manifest-domain', 'native_verified_block_manifest_sha384']),
    ('sheng_core', 'patches/xnu-12377/offline-owner-systemos-mount.patch',
     ['dyld_flags |= UINT64_C(8)', 'native_owner_publish_boot_manifest', 'load_init_program']),
    ('sheng_core', 'patches/xnu-12377/offline-owner-root-binding-audit.patch',
     ['FSIOC_KERNEL_ROOTAUTH', 'native_verified_block_root_authorized']),
    ('forsheng', 'docs/macos26-security.md', ['Image4、AMFI 和 CoreEntitlements 注册真实接口', 'ARM64E']),
    ('forsheng', 'platform/sheng/macos26/patches/0048-qemu-development-dyld-ignition.patch',
     ['sheng_qemu_no_ignition_enabled', 'skipIgnition']),
    ('verified_root', 'src/verified_root.c', ['vr_open_header', 'vr_verify_block']),
]

# ADT properties that decide the handoff for the original Image4 on macOS 27.3.
Q8B_CHOSEN_PROPS = ['boot-manifest-hash', 'owner-boot-manifest-domain', 'manifest-properties',
                    'gid-aes-key', 'entangle-nonce', 'amfi-only-platform-code', 'crypto-hash-method',
                    'lp-sip1', 'ephemeral-storage', 'security-domain', 'board-id']


def _git_show(repo, revision, path):
    return subprocess.check_output(['git', '-C', str(repo), 'show', f'{revision}:{path}'], text=True,
                                   errors='replace')


def check_reference_markers(refs_root):
    """Verify every cited marker exists in the pinned revision; missing refs are reported."""
    checked, missing = [], []
    for key, path, markers in REFERENCE_MARKERS:
        rel, revision = PINS[key]
        repo = Path(refs_root) / rel
        if not (repo / '.git').exists():
            missing.append(f'{key}:{path} (reference checkout absent)')
            continue
        try:
            text = _git_show(repo, revision, path)
        except subprocess.CalledProcessError:
            missing.append(f'{key}:{path} (not at pinned revision)')
            continue
        absent = [m for m in markers if m not in text]
        if absent:
            missing.append(f'{key}:{path} missing {absent}')
        else:
            checked.append(f'{key}:{path}')
    return {'checked': checked, 'missing': missing, 'ok': not missing}


def read_q8b_adt(path):
    """Return presence/meaning of the chosen properties that gate Image4 on Q8B."""
    import sys
    sys.path.insert(0, str(ROOT / 'scripts'))
    from report import decode
    blob = Path(path).read_bytes()
    chosen = decode(blob)['chosen']
    facts = {}
    for name in Q8B_CHOSEN_PROPS:
        if name == 'lp-sip1':
            value = chosen.get('asmb', {}).get('lp-sip1')
            facts[name] = 'absent' if value is None else int.from_bytes(value, 'little')
            continue
        if name not in chosen:
            facts[name] = 'absent'
            continue
        value = chosen[name]
        if isinstance(value, dict):
            if name == 'manifest-properties':
                facts[name] = 'empty' if not value else f'node with {len(value)} properties'
            else:
                facts[name] = f'node with {len(value)} propert{"y" if len(value) == 1 else "ies"}'
            continue
        if name == 'boot-manifest-hash':
            facts[name] = 'present' if value else 'empty'
        elif name == 'owner-boot-manifest-domain':
            facts[name] = 'present' if value else 'empty'
        elif name == 'manifest-properties':
            facts[name] = 'empty' if not value else f'{len(value)} bytes'
        elif name == 'gid-aes-key':
            facts[name] = 'present-nonzero' if any(value) else 'absent-or-zero'
        elif name == 'entangle-nonce':
            facts[name] = 'present-nonzero' if any(value) else 'absent-or-zero'
        else:
            facts[name] = 'present' if value else 'empty'
    return {'path': str(path), 'size': len(blob), 'properties': facts}


def gaps_for_q8b(q8b):
    """List which sheng owner-chain prerequisites the current Q8B ADT/inputs do not meet."""
    p = q8b['properties']
    gaps = []
    if p.get('gid-aes-key') != 'present-nonzero':
        gaps.append('chosen has no gid-aes-key: _encryptInit does not connect IOAESAccelerator for magazine slot encryption')
    if p.get('entangle-nonce') != 'present-nonzero':
        gaps.append('chosen has no entangle-nonce gate: _darwin_el2_entangle_nonce takes the early no-AES return unless a nonce slot exists')
    if p.get('boot-manifest-hash') == 'absent':
        gaps.append('chosen has no boot-manifest-hash: Image4 magazine read fails with error 7 before any query')
    if p.get('boot-manifest-hash') == 'empty' or p.get('owner-boot-manifest-domain') == 'empty':
        gaps.append('empty identity properties are not an authorization')
    gaps.append('Q8B tree has no VerifiedRoot policy or owner manifest publisher; no second verified block device exists '
                '(only 60/62/63-file APFS md0 RAM disk, no real storage driver)')
    return gaps


def build_report(adt_path=None, refs_root=ROOT):
    report = {'schema': 1, 'schemes': SCHEMES}
    if adt_path is None or not Path(adt_path).is_file():
        report['q8b_adt'] = {'path': str(adt_path), 'present': False}
        report['gaps'] = ['no Q8B ADT supplied; run with --adt PATH']
        return report
    q8b = read_q8b_adt(adt_path)
    report['q8b_adt'] = q8b
    report['gaps'] = gaps_for_q8b(q8b)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adt', type=Path, default=DEFAULT_ADT)
    parser.add_argument('--refs', type=Path, default=ROOT)
    parser.add_argument('--check-refs', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    report = build_report(args.adt, args.refs)
    if args.check_refs:
        report['reference_markers'] = check_reference_markers(args.refs)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if not args.check_refs or report['reference_markers']['ok'] else 1
    print('Q8B boot-auth architecture comparison (host, read-only)')
    for name, scheme in SCHEMES.items():
        print(f'\n[{name}] {scheme["project"]}')
        print('  trust:', scheme['trust_source'])
    print('\nQ8B ADT facts:')
    for k, v in report.get('q8b_adt', {}).get('properties', {}).items():
        print(f'  {k}: {v}')
    print('\nGaps against sheng owner chain prerequisites:')
    for g in report.get('gaps', []):
        print('  -', g)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
