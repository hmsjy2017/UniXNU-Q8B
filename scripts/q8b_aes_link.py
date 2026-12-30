"""Relink two experimental, non-bootable inputs in a completed macOS CI tree."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from ci_usb import ROOT, UP, require, sha
from prelink import WORK, export, spec
from q8b_aes import META, PREPARED, audit, bindings, compile_command, prepare_variants

STORAGE_REVISION = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'


def adapters():
    code, absolute = ['.text', '.p2align 2'], []
    for name, address in bindings().items():
        target = name
        if name != META:
            target += '.original'
            code.extend([f'.globl {name}', f'{name}:', 'bti c', f'b {target}'])
        absolute.extend([f'.globl {target}', f'.set {target}, {address:#x}'])
    return {'methods': code, 'addresses': absolute}


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def storage_headers(tree):
    """Prepare the pinned macOS IOStorageFamily headers (same input as sheng)."""
    out = tree/'build/storage-abi'
    header = out/'include/IOKit/storage/IOBlockStorageDevice.h'
    if not header.is_file():
        source = Path(os.environ.get('Q8B_STORAGE_SOURCE', UP/'refer/IOStorageFamily')).resolve()
        run('python3', UP/'scripts/prepare-storage-headers.py', '--source', source,
            '--revision', STORAGE_REVISION, '--output', out)
    require(header.is_file(), 'macOS IOStorageFamily headers missing')
    return out/'include'


def build():
    tree = WORK/'tree'
    native = tree/spec()['kernel']
    record = native.parent/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    recipe = json.loads(record.read_text().strip().rstrip(','))
    work = ROOT/'out/aes-link'
    work.mkdir(parents=True, exist_ok=False)
    variants = prepare_variants(UP/'drivers/SoftwareAES', work)
    shutil.copyfile(ROOT/'ci/Q8BSoftwareAES.cpp', work/'Q8BSoftwareAES.cpp')
    run(*compile_command(recipe, tree, work, 'Q8BSoftwareAES'),
        '-I', variants['software'], cwd=recipe['directory'])
    # QEMU-only IOKit RAM block transport: expose the memory disk through
    # NativeRamBlock so APFS and the BaseSystem mount phase can see real
    # IOMedia/AppleAPFSContainer objects instead of the offline md0 shortcut.
    ram = UP/'drivers/RamBlock'
    require((ram/'NativeRamBlock.cpp').is_file(), 'pinned UniXNU RamBlock source missing')
    for name in ('DirectConcurrent.h', 'DirectDisk.h', 'DirectUnmap.h', 'PersistOverlay.h',
                 'SeedDisk.h', 'SparseDisk.h', 'VolatileDisk.h', 'VolatilePool.h'):
        if (ram/name).is_file():
            shutil.copyfile(ram/name, work/name)
    shutil.copyfile(ram/'NativeRamBlock.cpp', work/'NativeRamBlock.cpp')
    # The kernel keeps the iOS target triple, so TargetConditionals gives
    # TARGET_OS_OSX 0. The macOS IOStorageFamily has the TARGET_OS_OSX
    # members (doLockUnlockMedia, reportLockability, reportPollRequirements,
    # doDiscard); without them every later IOBlockStorageDevice vtable slot
    # sits early and the original IOBlockStorageDriver fails PAC on its calls.
    headers = storage_headers(tree)
    macos_target = work/'macos-target.h'
    macos_target.write_text('/* Generated: the macOS IOStorageFamily ABI on the iOS-triple kernel. */\n'
                            '#include <TargetConditionals.h>\n'
                            '#undef TARGET_OS_OSX\n'
                            '#define TARGET_OS_OSX 1\n')
    command = compile_command(recipe, tree, work, 'NativeRamBlock')
    command = [command[0], '-I', str(headers), '-include', str(macos_target), *command[1:]]
    run(*command, cwd=recipe['directory'])
    for stem, src in (('Q8BRamBlockBindings', ROOT/'ci/Q8BRamBlockBindings.S'),
                      ('Q8BRamBlockStubs', ROOT/'ci/Q8BRamBlockStubs.S')):
        run('xcrun', 'clang', '-target', 'arm64e-apple-ios27.0', '-c', src, '-o', work/(stem+'.o'))
    for name, lines in adapters().items():
        source = work/(name+'.S')
        source.write_text('\n'.join(lines)+'\n')
        run('xcrun', 'clang', '-target', 'arm64e-apple-ios27.0', '-c', source, '-o', source.with_suffix('.o'))
    llvm = Path(subprocess.check_output(['brew', '--prefix', 'llvm'], text=True).strip())/'bin'
    baseline = (tree/'scripts/build-xnu-4k-baseline.sh').read_text()
    flags = re.search(r'^EXTRA_CFLAGS=\$\{XNU_EXTRA_CFLAGS:-(.+)\}$', baseline, re.M)
    require(flags and 'XNU_EXTRA_LD_ARCHIVES' in baseline, 'unexpected upstream build flags')
    armcpu = subprocess.check_output(['python3', ROOT/'scripts/q8b_armcpu.py'], text=True).strip()
    inputs = [work/(name+'.o') for name in ('Q8BSoftwareAES', 'NativeRamBlock', 'Q8BRamBlockBindings',
                                             'Q8BRamBlockStubs', 'methods', 'addresses')]
    env = dict(os.environ, XNU_EXTRA_CFLAGS=flags[1]+' -DQ8B_SOFTWARE_AES=1 -DXNU_NATIVE_RAM_BLOCK=1')
    bsd = native.parent/'bsd/DEVELOPMENT/bsd_init.o'
    tables = native.parent/'iokit/DEVELOPMENT/KernelConfigTables.o'
    tables_cpo = native.parent/'iokit/DEVELOPMENT/KernelConfigTables.cpo'
    require(bsd.is_file() and native.is_file(), 'missing prelink build')
    # The upstream stamp tracks its own archives only. Invalidate the two
    # affected targets on entry and exit, including after a failed experiment.
    bsd.unlink()
    tables.unlink(missing_ok=True)
    tables_cpo.unlink(missing_ok=True)
    try:
        for variant, folder in variants.items():
            source, obj, late = folder/'NativeAES.cpp', folder/'NativeAES.o', folder/'late.o'
            if variant == 'software':
                object_dir = ROOT/'out/aes-object'
                report = json.loads((object_dir/'report.json').read_text())
                require(report.get('source_sha256') == PREPARED and
                        report.get('object_sha256') == sha(object_dir/'NativeAES.o'),
                        'stale or mismatched software AES object')
                shutil.copyfile(object_dir/'NativeAES.o', obj)
            else:
                run(*compile_command(recipe, tree, folder), cwd=recipe['directory'])
            audit(obj.read_bytes())
            run(llvm/'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp', obj, late)
            require(b'__mod_init_func' not in late.read_bytes(), 'early constructor retained')
            env['XNU_EXTRA_LD_ARCHIVES'] = ' '.join(map(str, [*inputs, late]))
            native.unlink(missing_ok=True)
            run(UP/'unixnu', 'build', 'kernel', '--skip-prelink', '-D', ROOT, '--out',
                ROOT/'out/prelink-host', '--local-module', armcpu, env=env)
            export(ROOT/'out'/('input-'+variant), dict(variant=variant, source_sha256=sha(source),
                                                      object_sha256=sha(obj)))
    finally:
        bsd.unlink(missing_ok=True)
        tables.unlink(missing_ok=True)
        tables_cpo.unlink(missing_ok=True)
        native.unlink(missing_ok=True)


if __name__ == '__main__':
    build()
