#!/usr/bin/env python3
"""Compile the Q8B root block drivers against the macOS 27.3 host tree.

Builds NativeVirtioBlock (verified multi-policy bundle) and NativeRamBlock with
the pinned macOS IOStorageFamily headers, the Q8B TARGET_OS_OSX=1 override and
the original mac17j IOBlockStorageDevice bindings from ci/Q8BRamBlockBindings.S.
Outputs go to out/q8b-root/drivers and are copied into the host build tree.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UP = Path(os.environ.get('UNIXNU', ROOT.parent / 'UniXNU')).resolve()
TREE = ROOT / 'out/host/q8b/macos-27.3-26C5035r/q8b_macos/tree'
STORAGE_REVISION = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def storage_headers(tree):
    out = tree / 'build/storage-abi'
    header = out / 'include/IOKit/storage/IOBlockStorageDevice.h'
    if not header.is_file():
        source = Path(os.environ.get('Q8B_STORAGE_SOURCE', UP / 'refer/IOStorageFamily')).resolve()
        run('python3', str(UP / 'scripts/prepare-storage-headers.py'), '--source', str(source),
            '--revision', STORAGE_REVISION, '--output', str(out))
    if not header.is_file():
        raise SystemExit('macOS IOStorageFamily headers missing')
    return out / 'include'


def recipe_command(record, source, destination, extra):
    args = record['arguments']
    command, index = [], 0
    while index < len(args):
        value = args[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command += ['-o', str(destination)]
            index += 1
        elif value == '-Xclang' and index + 1 < len(args) and args[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1
    command.extend(extra)
    return command


def target_triple(record):
    args = record['arguments']
    for index, value in enumerate(args):
        if value == '-target' and index + 1 < len(args):
            return args[index + 1]
        if value.startswith('-target=') or value.startswith('--target='):
            return value.split('=', 1)[1]
    return os.environ.get('Q8B_TARGET_TRIPLE', 'arm64e-apple-ios27.0')


def compile_driver(name, source, destination, record, extra, out):
    command = recipe_command(record, source, destination, extra)
    (out / f'{name}-command.json').write_text(json.dumps(command, indent=2) + '\n')
    result = subprocess.run(command, cwd=record['directory'], capture_output=True, text=True)
    (out / f'{name}.log').write_text(result.stdout + result.stderr)
    if result.returncode:
        print(result.stderr[-3000:])
        raise SystemExit(f'{name}: compile failed')
    return command


def undefined_symbols(obj):
    nm = subprocess.run(['xcrun', 'nm', '-u', str(obj)], capture_output=True, text=True)
    if nm.returncode:
        raise SystemExit('nm failed: ' + nm.stderr[-500:])
    names = []
    for line in nm.stdout.splitlines():
        parts = line.split()
        if parts:
            names.append(parts[-1])
    return sorted(set(names))


def binding_names():
    text = (ROOT / 'ci/Q8BRamBlockBindings.S').read_text()
    return set(re.findall(r'^\.globl (\S+)', text, re.M))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', type=Path, default=TREE)
    parser.add_argument('--output', type=Path, default=ROOT / 'out/q8b-root/drivers')
    args = parser.parse_args()
    tree, out = args.tree.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    recipe = json.loads((tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/'
                         'IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    triple = target_triple(recipe)
    headers = storage_headers(tree)
    osfmk = tree / '.cache/xnu-work/osfmk'
    warns = ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-c99-designator',
             '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
             '-Wno-unnecessary-virtual-specifier', '-Wno-missing-include-dirs']
    # The kernel keeps the iOS target triple; make the macOS IOStorageFamily ABI visible.
    macos_target = out / 'macos-target.h'
    macos_target.write_text('/* Generated: the macOS IOStorageFamily ABI on the iOS-triple kernel. */\n'
                            '#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n'
                            '#define TARGET_OS_OSX 1\n')
    report = {'tree': str(tree), 'target_triple': triple, 'drivers': {}}
    bound = binding_names()

    # --- NativeVirtioBlock: verified multi-policy bundle ---
    vdir = out / 'virtio-mmio-block-verified-bundle'
    vdir.mkdir(parents=True, exist_ok=True)
    vsource = ROOT / 'ci/Q8BNativeVirtioBlock.cpp'
    if not vsource.is_file():
        raise SystemExit('Q8B-adapted NativeVirtioBlock.cpp missing')
    # C++ prelude: expose the macOS 27.3 kernel-private VM declarations with C linkage.
    prelude = out / 'native-virtio-prelude.h'
    prelude.write_text(
        '/* Generated: macOS 27.3 kernel-private VM declarations for the C++ block driver. */\n'
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        '#include <vm/vm_kern_xnu.h>\n#include <vm/vm_map.h>\n#include <mach/vm_types_unsafe.h>\n'
        '#ifdef MACH_KERNEL_PRIVATE\n#include <vm/vm_map_internal.h>\n#else\n'
        'extern kern_return_t vm_map_protect(vm_map_t, vm_map_offset_ut, vm_map_offset_ut, boolean_t, vm_prot_ut);\n'
        '#endif\n'
        '#ifdef __cplusplus\n}\n#endif\n')
    vobj = vdir / 'NativeVirtioBlock.o'
    vextra = ['-I', str(headers), '-I', str(UP / 'kits/VerifiedRoot/include'),
              '-I', str(UP / 'drivers/VirtioMmioBlock'), '-I', str(osfmk),
              '-include', str(prelude),
              '-DNATIVE_VERIFIED_BLOCK=1', '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', *warns]
    compile_driver('NativeVirtioBlock', vsource, vobj, recipe, vextra, vdir)
    vundef = undefined_symbols(vobj)
    vstorage = [s for s in vundef if 'IOBlockStorageDevice' in s]
    vmissing = [s for s in vstorage if s not in bound]
    (vdir / 'undefined-symbols.json').write_text(json.dumps(
        {'undefined': vundef, 'storage_imports': vstorage, 'missing_storage_bindings': vmissing},
        indent=2) + '\n')
    vpayload = {'object': str(vobj), 'undefined': len(vundef), 'storage_imports': len(vstorage),
                'missing_storage_bindings': vmissing, 'archive': None}
    if not vmissing:
        run('xcrun', 'clang', '-target', triple, '-c', str(ROOT / 'ci/Q8BRamBlockBindings.S'),
            '-o', str(vdir / 'Q8BRamBlockBindings.o'))
        archive = vdir / 'libVirtioMmioBlock.a'
        archive.unlink(missing_ok=True)
        run('xcrun', 'ar', 'rcs', str(archive), str(vobj), str(vdir / 'Q8BRamBlockBindings.o'))
        vpayload['archive'] = str(archive)
    report['drivers']['NativeVirtioBlock'] = vpayload
    vtree = tree / 'build/virtio-mmio-block-verified-bundle'
    vtree.mkdir(parents=True, exist_ok=True)
    for item in vdir.iterdir():
        if item.is_file():
            shutil.copyfile(item, vtree / item.name)

    # --- NativeRamBlock (Data seed transport, legacy bindings already exist) ---
    rdir = out / 'ram-block'
    rdir.mkdir(parents=True, exist_ok=True)
    rsource = UP / 'drivers/RamBlock/NativeRamBlock.cpp'
    if not rsource.is_file():
        raise SystemExit('pinned RamBlock source missing')
    robj = rdir / 'NativeRamBlock.o'
    rextra = ['-I', str(headers), '-I', str(UP / 'drivers/RamBlock'), '-I', str(osfmk),
              '-include', str(macos_target), *warns]
    compile_driver('NativeRamBlock', rsource, robj, recipe, rextra, rdir)
    rundef = undefined_symbols(robj)
    rstorage = [s for s in rundef if 'IOBlockStorageDevice' in s]
    rmissing = [s for s in rstorage if s not in bound]
    (rdir / 'undefined-symbols.json').write_text(json.dumps(
        {'undefined': rundef, 'storage_imports': rstorage, 'missing_storage_bindings': rmissing},
        indent=2) + '\n')
    rpayload = {'object': str(robj), 'undefined': len(rundef), 'storage_imports': len(rstorage),
                'missing_storage_bindings': rmissing, 'archive': None}
    if not rmissing:
        for stem, src in (('Q8BRamBlockBindings', ROOT / 'ci/Q8BRamBlockBindings.S'),
                          ('Q8BRamBlockStubs', ROOT / 'ci/Q8BRamBlockStubs.S')):
            run('xcrun', 'clang', '-target', triple, '-c', str(src), '-o', str(rdir / (stem + '.o')))
        rarchive = rdir / 'libRamBlock.a'
        rarchive.unlink(missing_ok=True)
        run('xcrun', 'ar', 'rcs', str(rarchive), str(robj), str(rdir / 'Q8BRamBlockBindings.o'),
            str(rdir / 'Q8BRamBlockStubs.o'))
        rpayload['archive'] = str(rarchive)
    report['drivers']['NativeRamBlock'] = rpayload
    rtree = tree / 'build/ram-block'
    rtree.mkdir(parents=True, exist_ok=True)
    for item in rdir.iterdir():
        if item.is_file():
            shutil.copyfile(item, rtree / item.name)

    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    if rmissing:
        raise SystemExit('NativeRamBlock has unbound IOBlockStorageDevice imports')


if __name__ == '__main__':
    main()
