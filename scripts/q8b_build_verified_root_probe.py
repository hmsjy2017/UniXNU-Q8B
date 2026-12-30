#!/usr/bin/env python3
"""Build the Q8B VerifiedRoot probe archive from the Q8B macOS 27.3 owner policies.

Adapted from pinned UniXNU scripts/build-verified-root-probe.py for the Q8B
macOS 27.3 / 26C5035r images.  The OS and SystemOS images are exact multiples
of 4096 bytes (the final OS block is 4096 bytes, not the 1536-byte tail of the
iPadOS 17.7.11 image).
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UP = Path(os.environ.get('UNIXNU', ROOT.parent / 'UniXNU')).resolve()
TREE = ROOT / 'out/host/q8b/macos-27.3-26C5035r/q8b_macos/tree'

OS_SHA = '40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70'
OS_BLOCKS = 3538432
SYS_SHA = '14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3'
SYS_BLOCKS = 712192
OS_UUID = '84581E99-85BE-4957-AC53-2947E887B3E4'
SYS_UUID = '6678E466-2F88-4C56-9408-DC7361BAA0BA'


def load_policy(folder, expected_sha, expected_blocks, expected_uuid):
    meta = json.loads((folder / 'verification.json').read_text())
    key = (folder / 'trusted-key.bin').read_bytes()
    manifest = (folder / 'manifest.bin').read_bytes()
    if len(key) != 395 or len(manifest) < 544:
        raise SystemExit(f'{folder}: invalid policy files')
    if (meta.get('image_sha256') != expected_sha or
            meta.get('blocks_verified') != expected_blocks or
            meta.get('volume_uuid') != expected_uuid):
        raise SystemExit(f'{folder}: policy does not describe the Q8B macOS 27.3 image')
    if not (meta.get('signature_verified_by_openssl') and
            meta.get('block_table_verified_against_image') and
            meta.get('real_c_signature_and_block_verification')):
        raise SystemExit(f'{folder}: policy signature/block table was not verified')
    if hashlib.sha256(key).hexdigest() != meta.get('trusted_key_sha256'):
        raise SystemExit(f'{folder}: trusted key hash mismatch')
    if len(manifest) != 544 + expected_blocks * 32:
        raise SystemExit(f'{folder}: unexpected manifest size')
    return meta, key, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy-root', type=Path, default=ROOT / 'out/dev/aes-full',
                        help='directory containing verified-root-os-q8b and verified-root-systemos-q8b')
    parser.add_argument('--output', type=Path,
                        default=ROOT / 'out/q8b-root/verified-root-os-xnu-bundle')
    parser.add_argument('--stage-only', action='store_true',
                        help='validate policies and write inputs.S only; skip xcrun compile/ar')
    args = parser.parse_args()
    policy_root = args.policy_root.resolve()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)

    os_dir = policy_root / 'verified-root-os-q8b'
    sys_dir = policy_root / 'verified-root-systemos-q8b'
    os_meta, os_key, os_manifest = load_policy(os_dir, OS_SHA, OS_BLOCKS, OS_UUID)
    sys_meta, sys_key, sys_manifest = load_policy(sys_dir, SYS_SHA, SYS_BLOCKS, SYS_UUID)
    if os_key != sys_key:
        raise SystemExit('OS and SystemOS policies use different anchors')

    os_samples = (os_dir / 'original-samples.bin').read_bytes()
    sys_samples = (sys_dir / 'original-samples.bin').read_bytes()
    if len(os_samples) != 4 * 4096 or len(sys_samples) != 4 * 4096:
        raise SystemExit('Require four 4096-byte original samples per image')
    os_indices = [0, 1, OS_BLOCKS // 2, OS_BLOCKS - 1]
    sys_indices = [0, 1, SYS_BLOCKS // 2, SYS_BLOCKS - 1]
    lengths = [4096] * 4

    assembly = out / 'inputs.S'
    assembly.write_text(
        '// Generated ignored crypto inputs; never a boot-root authorization.\n'
        '// Relocation-free manifest blobs live in __DATA,__vroot. Native __DATA\n'
        '// does not fit the root __DATA hole, so XnuPrelink defers it to its\n'
        '// dedicated __NATIVE_DATA root segment instead of the tight 2.6 MiB\n'
        '// native __DATA_CONST gap before the first retained kext.\n'
        '.section __DATA,__vroot\n.balign 8\n'
        '.globl _verified_root_manifest\n'
        '_verified_root_manifest:\n.incbin "' + str(os_dir / 'manifest.bin') + '"\n'
        '.balign 8\n.globl _verified_root_key\n_verified_root_key:\n.incbin "' + str(os_dir / 'trusted-key.bin') + '"\n'
        '.balign 8\n.globl _verified_root_samples\n_verified_root_samples:\n.incbin "' + str(os_dir / 'original-samples.bin') + '"\n'
        '.balign 8\n.globl _verified_root_systemos_manifest\n_verified_root_systemos_manifest:\n'
        '.incbin "' + str(sys_dir / 'manifest.bin') + '"\n'
        '.balign 8\n'
        '// Pointer/size values stay in __DATA_CONST,__const (no text relocations).\n'
        '.section __DATA_CONST,__const\n.balign 8\n'
        '.globl _verified_root_manifest_bytes\n_verified_root_manifest_bytes:\n.quad ' + str(len(os_manifest)) + '\n'
        '.globl _verified_root_sample_indices\n_verified_root_sample_indices:\n'
        '.quad ' + ','.join(map(str, os_indices)) + '\n'
        '.globl _verified_root_sample_lengths\n_verified_root_sample_lengths:\n'
        '.quad ' + ','.join(map(str, lengths)) + '\n'
        '.globl _verified_root_policies, _verified_root_policy_count\n'
        '_verified_root_policies:\n'
        '.quad _verified_root_manifest, ' + str(len(os_manifest)) + '\n'
        '.quad _verified_root_systemos_manifest, ' + str(len(sys_manifest)) + '\n'
        '_verified_root_policy_count:\n.quad 2\n')

    if args.stage_only:
        print(assembly)
        return

    recipe_path = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/bsd_init.o.json'
    record = json.loads(recipe_path.read_text().strip().rstrip(','))
    # The kernel build creates EXPORT_HDRS/libsa under build/xnu/obj only; the
    # bsd compile record names the one under ios-obj, and the probe compiles
    # with -Werror, so a missing include directory stops it (same as upstream).
    (TREE / 'build/xnu/ios-obj/EXPORT_HDRS/libsa').mkdir(parents=True, exist_ok=True)
    sources = (UP / 'kits/VerifiedRoot/src/verified_root.c',
               UP / 'kits/VerifiedRoot/adapters/xnu_crypto.c',
               UP / 'scripts/qemu-entry/verified-root-probe.c')
    objects = []
    for source in sources:
        destination = out / (source.stem + '.o')
        compile_args, command, index = record['arguments'], [], 0
        while index < len(compile_args):
            value = compile_args[index]
            if value == record['file']:
                command.append(str(source))
            elif value == '-o':
                command += ['-o', str(destination)]
                index += 1
            elif value in ('-MF', '-MJ'):
                index += 1
            elif value not in ('-MD', '-MP'):
                command.append(value)
            index += 1
        command += ['-I' + str(UP / 'kits/VerifiedRoot/include'), '-Werror', '-Wno-missing-include-dirs']
        if source.name == 'verified-root-probe.c':
            # macOS 27.3 XNU moved the 5-argument kmem_alloc/KMA_* declarations
            # to the kernel-private vm_kern_xnu.h (public vm_kern.h only has the
            # 3-argument form, and only when XNU_KERNEL_PRIVATE is not set).
            command += ['-include', 'vm/vm_kern_xnu.h']
        (out / (source.stem + '-command.json')).write_text(json.dumps(command, indent=2) + '\n')
        result = subprocess.run(command, cwd=record['directory'], capture_output=True, text=True)
        (out / (source.stem + '.log')).write_text(result.stdout + result.stderr)
        if result.returncode:
            raise SystemExit(result.stderr[-3500:])
        objects.append(destination)

    # Take the target triple from the same XNU compile recipe the kernel uses;
    # kernel_target.py only defaults to iOS 17 when UNIXNU_IOS_VERSION is unset.
    triple = None
    compile_args = record['arguments']
    for index, value in enumerate(compile_args):
        if value == '-target' and index + 1 < len(compile_args):
            triple = compile_args[index + 1]
        elif value.startswith('-target='):
            triple = value.split('=', 1)[1]
        elif value.startswith('--target='):
            triple = value.split('=', 1)[1]
    if not triple:
        triple = os.environ.get('Q8B_TARGET_TRIPLE', 'arm64e-apple-ios27.0')
    subprocess.run(['xcrun', 'clang', '-target', triple, '-c', str(assembly), '-o', str(out / 'inputs.o')], check=True)
    objects.append(out / 'inputs.o')
    for obj in objects:
        data = obj.read_bytes()
        magic, cpu, subtype, kind = struct.unpack_from('<4I', data)
        if (magic, cpu, kind) != (0xfeedfacf, 0x100000c, 1):
            raise SystemExit(f'{obj}: expected an ARM64 Mach-O object')
        if (subtype & 0xffffff) not in (0, 2):
            raise SystemExit(f'{obj}: expected arm64 or arm64e object')

    archive = out / 'libVerifiedRootProbe.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)
    records = [dict(manifest_sha256=hashlib.sha256(os_manifest).hexdigest(), image_bytes=os_meta['image_bytes']),
               dict(manifest_sha256=hashlib.sha256(sys_manifest).hexdigest(), image_bytes=sys_meta['image_bytes'])]
    (out / 'inputs.json').write_text(json.dumps(dict(
        manifest_sha256=hashlib.sha256(os_manifest).hexdigest(),
        manifest_bytes=len(os_manifest),
        trusted_key_sha256=os_meta['trusted_key_sha256'],
        original_image_sha256=os_meta['image_sha256'],
        original_block_count=os_meta['blocks_verified'],
        actual_sample_indices=os_indices, actual_sample_lengths=lengths,
        sample_sha256=hashlib.sha256(os_samples).hexdigest(),
        policy_bundle=True, policy_records=records,
        signed_volume_uuid=str(uuid.UUID(bytes=os_manifest[40:56])).upper(),
        archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
        target_triple=triple, boot_root_authenticated=False,
        original_image_modified=False, test_instrument_only=True), indent=2) + '\n')
    print(archive)


if __name__ == '__main__':
    main()
