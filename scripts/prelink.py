"""Export a non-bootable native input in CI. Build the Q8B collection locally."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import zipfile

from ci_usb import BOARD, ROOT, UP, publish, require, sha
from collection import (AMFI, ROOTS, check_collection, check_digests, check_input,
                        check_record, reserve_native_digest)

PROFILE = BOARD['board']['os_profile']
WORK = ROOT/'out/prelink-host/q8b'/PROFILE/'q8b_prelink'
CACHE_SHA = 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9'
INIT = '0xfffffe0009840dd4'
APFS = 'com.apple.filesystems.apfs'
STORAGE = {APFS, 'com.apple.driver.AppleEffaceableStorage', 'com.apple.iokit.IOStorageFamily'}
# Python sources and fixtures in UniXNU's gitlink 0ac4483f0ae82dda136c6fb831e43ddeb7924c30.
KIT_SHA = '1ef8d57fffb6a20302035e5a2991a7bee3e50730557c1c64000df246a8ccd710'


def select_kit(kit):
    digest = hashlib.sha256()
    for path in sorted([*kit.glob('*.py'), *kit.glob('fixtures/*.json')], key=lambda p: p.as_posix()):
        content = path.read_bytes().replace(b'\r\n', b'\n')
        digest.update(path.relative_to(kit).as_posix().encode() + b'\0' + hashlib.sha256(content).digest())
    require(digest.hexdigest() == KIT_SHA, 'unexpected XnuPrelink revision or local changes')
    sys.path.insert(0, str(kit.resolve()))


def spec():
    profile = tomllib.loads((UP/'profiles/os'/PROFILE/'profile.toml').read_text())
    settings = profile['kernel']['prelink']
    require(settings['kernelcache_sha256'] == CACHE_SHA and
            settings['early_security_init'] == AMFI + '=' + INIT and
            set(ROOTS) <= set(settings['roots']), 'unexpected OS profile')
    return settings


def export(output=ROOT/'out/prelink-input', variant=None):
    sys.path.insert(0, str(UP/'scripts'))
    from unixnu.config import parse_config
    config = parse_config((WORK/'.config').read_text())
    require(config['XNU_KERNEL_CHAINED_FIXUPS'] is True and config['XNU_ARM64_16K_PAGES'] is True
            and config['XNU_CRYPTO_BOOTSTRAP'] == 'prelinked'
            and config['XNU_TRUST_CACHE_RUNTIME'] is True, 'incorrect prelink configuration')
    native = WORK/'tree'/spec()['kernel']
    data = native.read_bytes()
    check_input(data)
    select_kit(UP/'kits/XnuPrelink')
    from kc_image import Image
    symbols = {name for names in Image(data).symbols().values() for name in names}
    require({'_unixnu_kernel_stack_shift', '_ipc_kernel_map', '_kernel_map'} <= symbols,
            'missing native symbols required by the 26C5035r prelink map')
    revision = os.getenv('GITHUB_SHA') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    record = dict(profile=PROFILE, revision=revision, mode='prelink-input',
                  sha256=hashlib.sha256(data).hexdigest(), kernelcache_sha256=CACHE_SHA)
    if variant:
        require({'_q8b_start_software_aes', '_q8b_aes_state', '_native_aes_kat_status',
                 '_native_aes_registered', '__ZTV9NativeAES'} <= symbols, 'missing linked provider')
        record['provider'] = variant
    else:
        require('__ZTV9NativeAES' not in symbols, 'unexpected provider in baseline')
    output.mkdir()
    (output/'native.noctf').write_bytes(data)
    (output/'input.json').write_text(json.dumps(record, indent=2) + '\n')
    print('Non-bootable input for local assembly', record)


def read_input(archive, revision):
    with zipfile.ZipFile(archive) as bundle:
        require(sorted(bundle.namelist()) == ['input.json', 'native.noctf'], 'expected Q8B prelink input ZIP')
        require(bundle.getinfo('input.json').file_size <= 4096 and
                bundle.getinfo('native.noctf').file_size <= 256 << 20, 'oversized input')
        record = json.loads(bundle.read('input.json'))
        data = bundle.read('native.noctf')
    require(record['mode'] == 'prelink-input' and record['profile'] == PROFILE and
            record['revision'] == revision and record['kernelcache_sha256'] == CACHE_SHA and
            record['sha256'] == hashlib.sha256(data).hexdigest(), 'wrong revision, profile or input hash')
    check_input(data)
    return data


def dependencies(cache, kit, md0_probe=False):
    require(sha(cache) == CACHE_SHA, 'expected decompressed mac17j 26C5035r kernelcache')
    settings = spec()
    select_kit(kit)
    from fileset_emit import Image, dependency_closure
    image = Image(cache.read_bytes())
    closure = dependency_closure(image, ROOTS)
    members = closure.intersection(image.entries)
    require(len(closure) == 14 and len(members) == 7 and set(ROOTS) <= members,
            'unexpected security component dependencies')
    if md0_probe:
        extended = dependency_closure(image, (*ROOTS, APFS))
        require(APFS in settings['roots'] and extended == closure | STORAGE
                and STORAGE <= image.entries.keys() and not STORAGE & closure,
                'unexpected APFS probe dependencies')
        closure, members = extended, members | STORAGE
    print('Verified mac17j kernelcache and selected', sorted(closure))
    return closure, members


def assemble(args):
    dest = args.output.resolve()
    require(not dest.exists(), 'choose a new output directory')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    data = read_input(args.archive, revision)
    closure, members = dependencies(args.cache, args.kit, args.md0_probe)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as directory:
        native = Path(directory)/'native.noctf'
        native.write_bytes(reserve_native_digest(data))
        candidate = Path(directory)/'kernel.macho'
        cmd = [sys.executable, '-B', args.kit/'emit_prelink.py', '--kernel', native,
               '--prelinked', args.cache, '--slide=0', '--page-size', '16384',
               '--early-security-init', AMFI + '=' + INIT, '--output', candidate]
        for root in ROOTS:
            cmd += ['--root', root]
        if args.md0_probe:
            cmd += ['--root', APFS]
        result = subprocess.run(cmd)
        if result.returncode:
            failure = candidate.with_suffix('.json')
            if failure.is_file():
                print('Unresolved references:', json.loads(failure.read_text()).get('missing'))
            result.check_returncode()
        report = json.loads(candidate.with_suffix('.json').read_text())
        image = candidate.read_bytes()
        check_record(report, image, sha(native), CACHE_SHA, closure, INIT)
        info = check_collection(image, members)
        check_digests(image, report['statistics'])
        info.update(mode='prelinked', revision=revision, sha256=report['candidate_sha256'],
                    source_native_sha256=hashlib.sha256(data).hexdigest(),
                    inputs=report['inputs'], closure=sorted(closure), page_size=16384)
        publish(dest, candidate, info, md0_probe=args.md0_probe)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('export')
    for name in ('check', 'assemble'):
        p = sub.add_parser(name)
        p.add_argument('--cache', required=True, type=Path)
        p.add_argument('--kit', type=Path, default=UP/'kits/XnuPrelink')
        p.add_argument('--md0-probe', action='store_true',
                       help='include APFS and probe a blank 4 MiB RAM disk (expected mount failure)')
        if name == 'assemble':
            p.add_argument('archive', type=Path)
            p.add_argument('--output', type=Path, default=ROOT/'out/prelinked-usb')
    args = parser.parse_args()
    if args.action == 'export':
        export()
    elif args.action == 'check':
        dependencies(args.cache, args.kit, args.md0_probe)
    else:
        assemble(args)
