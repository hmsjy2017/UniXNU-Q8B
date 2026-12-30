#!/usr/bin/env python3
"""Build the Q8B QEMU owner-root prelink input on macOS.

Expects the host tree (q8b_macos_defconfig) with the VerifiedRoot probe archive
(out/q8b-root/verified-root-os-xnu-bundle/libVerifiedRootProbe.a) and the
NativeVirtioBlock archive
(out/q8b-root/drivers/virtio-mmio-block-verified-bundle/libVirtioMmioBlock.a).
Compiles the Q8BSoftwareAES provider against the host-tree recipes, builds
q8b_root_defconfig as a prelink input in out/root-prelink-host, and exports
out/input-root/{native.noctf,input.json} for XnuPrelink assembly.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from ci_usb import BOARD, UP, require, sha
from prelink import export
import q8b_aes
import q8b_aes_link
from q8b_aes import audit, compile_command, prepare_variants

PROFILE = BOARD['board']['os_profile']
HOST_TREE = ROOT / 'out/host/q8b' / PROFILE / 'q8b_macos/tree'
ROOT_OUT = ROOT / 'out/root-prelink-host'
ROOT_WORK = ROOT_OUT / 'q8b' / PROFILE / 'q8b_root'


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=HOST_TREE)
    parser.add_argument('--output', type=Path, default=ROOT / 'out/input-root')
    parser.add_argument('--probe-archive', type=Path,
                        default=ROOT / 'out/q8b-root/verified-root-os-xnu-bundle/libVerifiedRootProbe.a')
    parser.add_argument('--virtio-archive', type=Path,
                        default=ROOT / 'out/q8b-root/drivers/virtio-mmio-block-verified-bundle/'
                                        'libVirtioMmioBlock.a')
    parser.add_argument('--ramblock-archive', type=Path,
                        default=ROOT / 'out/q8b-root/drivers/ram-block/libRamBlock.a')
    args = parser.parse_args()
    tree, probe, virtio = args.tree.resolve(), args.probe_archive.resolve(), args.virtio_archive.resolve()
    ramblock = args.ramblock_archive.resolve()
    require(tree.is_dir(), 'host build tree missing')
    require(probe.is_file(), 'VerifiedRoot probe archive missing')
    require(virtio.is_file(), 'VirtioMmioBlock archive missing')
    require(ramblock.is_file(), 'RamBlock archive missing')

    # 1) Q8BSoftwareAES provider objects from the host-tree compile recipe.
    work = ROOT / 'out/aes-link-root'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    variants = prepare_variants(UP / 'drivers/SoftwareAES', work)
    software = variants['software']
    shutil.copyfile(ROOT / 'ci/Q8BSoftwareAES.cpp', work / 'Q8BSoftwareAES.cpp')
    recipe_path = (tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/'
                   'IOPlatformExpert.cpo.json')
    require(recipe_path.is_file(), 'missing host IOPlatformExpert compile recipe')
    recipe = json.loads(recipe_path.read_text().strip().rstrip(','))
    run(*compile_command(recipe, tree, work, 'Q8BSoftwareAES'), '-I', str(software),
        cwd=recipe['directory'])
    run(*compile_command(recipe, tree, software), cwd=recipe['directory'])
    obj = software / 'NativeAES.o'
    audit(obj.read_bytes())
    llvm = Path(subprocess.check_output(['brew', '--prefix', 'llvm'], text=True).strip()) / 'bin'
    late = software / 'late.o'
    run(llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
        '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp', obj, late)
    require(b'__mod_init_func' not in late.read_bytes(), 'early constructor retained')
    for name, lines in q8b_aes_link.adapters().items():
        source = work / (name + '.S')
        source.write_text('\n'.join(lines) + '\n')
        run('xcrun', 'clang', '-target', 'arm64e-apple-ios27.0', '-c', str(source),
            '-o', str(source.with_suffix('.o')))
    run('xcrun', 'clang', '-target', 'arm64e-apple-ios27.0', '-c',
        str(ROOT / 'ci/Q8BRamBlockStubs.S'), '-o', str(work / 'Q8BRamBlockStubs.o'))
    # 1b) Fixed upstream AppleKeyStoreState + Q8B adaptation. q8b-keystore.patch
    # calls native_keystore_probe() after IOKitBSDInit published IOBSD.
    keystore = work / 'keystore'
    keystore.mkdir()
    for src, dst in ((ROOT / 'ci/AppleKeyStoreState/NativeKeyStoreEvents.cpp', 'NativeKeyStoreEvents.cpp'),
                     (ROOT / 'ci/Q8BKeyStoreProbe.cpp', 'Q8BKeyStoreProbe.cpp')):
        shutil.copyfile(src, keystore / dst)
    for stem in ('NativeKeyStoreEvents', 'Q8BKeyStoreProbe'):
        run(*compile_command(recipe, tree, keystore, stem),
            '-I', str(ROOT / 'ci/AppleKeyStoreState'), '-I', str(ROOT / 'ci'),
            cwd=recipe['directory'])
    keyevents_late = keystore / 'late.o'
    run(llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
        '--globalize-symbol=__GLOBAL__sub_I_NativeKeyStoreEvents.cpp',
        keystore / 'NativeKeyStoreEvents.o', keyevents_late)
    require(b'__mod_init_func' not in keyevents_late.read_bytes(),
            'early KeyStore constructor retained')

    # 2) Build q8b_root_defconfig as a prelink input.
    armcpu = subprocess.check_output(['python3', str(ROOT / 'scripts/q8b_armcpu.py')], text=True).strip()
    out_args = ['-D', str(ROOT), '--out', str(ROOT_OUT), '--local-module', armcpu]
    if ROOT_OUT.exists():
        shutil.rmtree(ROOT_OUT)
    run(UP / 'unixnu', 'defconfig', *out_args, 'q8b_root_defconfig')
    baseline = (tree / 'scripts/build-xnu-4k-baseline.sh').read_text()
    flags = re.search(r'^EXTRA_CFLAGS=\$\{XNU_EXTRA_CFLAGS:-(.+)\}$', baseline, re.M)
    require(flags and 'XNU_EXTRA_LD_ARCHIVES' in baseline, 'unexpected upstream build flags')
    env = dict(os.environ)
    env.update(
        XNU_EXTRA_CFLAGS=(flags[1] + ' -DQ8B_SOFTWARE_AES=1 -DQ8B_KEYSTORE_STATE=1'
                          ' -DXNU_NATIVE_VIRTIO_BLOCK=1 -DXNU_NATIVE_RAM_BLOCK=1'),
        XNU_EXTRA_LD_ARCHIVES=' '.join([
            '-Wl,-force_load,' + str(virtio),
            str(ramblock),
            str(work / 'Q8BSoftwareAES.o'), str(late),
            str(work / 'methods.o'), str(work / 'addresses.o'),
            str(keystore / 'Q8BKeyStoreProbe.o'), str(keyevents_late),
            str(work / 'Q8BRamBlockStubs.o')]),
        XNU_VERIFIED_ROOT_ARCHIVE=str(probe),
        # The pinned build script gates the NativeVirtioBlock env on XNU_NATIVE_AES
        # and owner-root trust on NativeVirtioBlock or XNU_SOURCE_STORAGE. Q8B uses
        # Q8BSoftwareAES (not generic NativeAES), so enable the personality at
        # compile time and satisfy the trust gate with XNU_SOURCE_STORAGE; no XNU
        # source patch consumes XNU_SOURCE_STORAGE as a compile-time macro.
        XNU_SOURCE_STORAGE='1',
        XNU_NATIVE_AES='0', XNU_NATIVE_VIRTIO_BLOCK='0', XNU_NATIVE_RAM_BLOCK='1',
    )
    run(UP / 'unixnu', 'build', 'kernel', '--skip-prelink', *out_args, env=env)

    # 3) Export the prelink input zip directory.
    if args.output.exists():
        shutil.rmtree(args.output)
    provider = dict(variant='software', source_sha256=sha(software / 'NativeAES.cpp'),
                    object_sha256=sha(obj))
    export(args.output, provider, work=ROOT_WORK)
    print('Q8B root input written to', args.output)


if __name__ == '__main__':
    main()
