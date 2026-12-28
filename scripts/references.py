"""Offline map of pinned example ports. Never import or execute their code."""
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT/'references.toml'
LIBRARY = ROOT/'out/references'
TOPICS = ('boot', 'kernel', 'adt', 'storage', 'apfs', 'dyld', 'launchd', 'services', 'graphics')


def load():
    data = tomllib.loads(INDEX.read_text(encoding='utf-8'))
    board = tomllib.loads((ROOT/'board.toml').read_text(encoding='utf-8'))
    if (data['schema_version'], data['profile'], data['page_size'], data['arch']) != (
            1, board['board']['os_profile'], board['arch']['page_size'], 'arm64e'):
        raise ValueError('reference index does not match the target')
    if set(data['topics']) != set(TOPICS):
        raise ValueError('incomplete reference topics')
    for project in data['projects'].values():
        if not re.fullmatch(r'[\w-]+/[\w-]+', project['repo']) or not re.fullmatch('[0-9a-f]{40}', project['revision']):
            raise ValueError('invalid reference source')
    return data


def checkout(project, paths, check):
    directory = LIBRARY/project['repo'].split('/')[1]
    status = dict(path=directory.relative_to(ROOT).as_posix(), state='missing')
    if not (directory/'.git').is_dir():
        return status

    def git(*args):
        return subprocess.check_output(['git', '--no-optional-locks', '-C', str(directory), *args],
                                       stderr=subprocess.DEVNULL, encoding='utf-8', timeout=10).strip()

    try:
        revision = git('rev-parse', 'HEAD')
        status.update(head=revision, state='matched' if revision == project['revision'] else 'different_revision')
        if check:
            missing = sorted(p for p in paths if not (directory/p).is_file())
            origin = git('remote', 'get-url', 'origin').removesuffix('.git')
            if origin != 'https://github.com/'+project['repo']:
                status['state'] = 'wrong_origin'
            elif missing:
                status.update(state='missing_sources', missing=missing)
            elif git('status', '--porcelain', '--untracked-files=no'):
                status['state'] = 'modified'
    except (OSError, subprocess.SubprocessError):
        status['state'] = 'unreadable'
    return status


def inventory(topic=None, check=False, compact=False):
    data = load().copy()
    topics = data['topics']
    if topic:
        topics = {topic: topics[topic]}
    projects = {}
    for name, project in data['projects'].items():
        paths = {p for area in topics.values() for p in area[name]['paths']}
        state = checkout(project, paths, check)
        if compact:
            projects[name] = dict(revision=project['revision'][:12], target=project['target'], **state)
        else:
            projects[name] = dict(**project, **state)
    if compact:
        return dict(index=INDEX.name, projects=projects, topics=list(topics),
                    guidance={key: topics[key]['reuse'] for key in ('kernel', 'launchd', 'services') if key in topics},
                    query='python scripts/dev.py refs --topic launchd --json')
    data.update(projects=projects, topics=topics)
    if check:
        data['missing_local'] = sorted({p for area in topics.values() for p in area['local'] if not (ROOT/p).is_file()})
        data['ok'] = not data['missing_local'] and all(p['state'] == 'matched' for p in projects.values())
    return data


def static_entries(bundle):
    """Read the v2 records from restore_probe.static_bundle's verified single module."""
    if len(bundle) < 32:
        raise ValueError('short static trust cache')
    modules, offset, version, count = struct.unpack_from('<III16xI', bundle)
    if (modules, offset, version) != (1, 8, 2) or not count or len(bundle) != 32 + 24*count:
        raise ValueError('unexpected v2 static trust cache')
    return {(digest, kind) for digest, kind in struct.iter_unpack('20sB3x', bundle[32:])}


def service_payload(source):
    """Read the pair from verified restore media and check both slices offline."""
    from ci_usb import require
    from restore_probe import DISK, cache_entries, component, dependencies, files, static_bundle
    disk = source.resolve()/'141-22079-021.dmg'
    component(disk, DISK)
    restore = cache_entries(disk.with_suffix('.dmg.trustcache'))
    static = static_entries(static_bundle(disk.with_name('141-22233-021.dmg.aea.trustcache')))
    job = 'System/Library/LaunchDaemons/com.apple.syslogd.plist'
    program = 'usr/sbin/syslogd'

    def read(name):
        try:
            return subprocess.check_output(['7z', 'x', '-so', str(disk), name], timeout=60)
        except subprocess.SubprocessError as exc:
            raise ValueError('cannot read '+name) from exc

    config = read(job)
    spec = plistlib.loads(config)
    require(spec['Label'] == 'com.apple.syslogd' and spec['ProgramArguments'] == ['/'+program]
            and spec['KeepAlive'] is True and spec['MachServices']['com.apple.system.logger'] is True,
            'unexpected syslogd job')
    image = read(program)
    names, pages = dependencies(image, restore)
    require(dependencies(image, static) == (names, pages), 'inconsistent service audit')
    manifest = files()
    payload = {job: config, program: image}
    report = dict(label=spec['Label'], mach_service='com.apple.system.logger',
                  sha256={name: hashlib.sha256(data).hexdigest() for name, data in payload.items()},
                  missing_from_md0=sorted(payload.keys()-manifest.keys()), direct_dependencies=sorted(names),
                  missing_dependencies=sorted(names-manifest.keys()), code_slots=pages,
                  matched_caches=['RestoreTrustCache', 'StaticTrustCache'], offline_only=True)
    return report, payload


def service_check(source):
    return service_payload(source)[0]


def compare_slots(fixture, fixups):
    """Compare metadata and family methods only. Kernel methods move on relink."""
    slide = int(fixture['collection_slide'], 16)
    base = int(fixture['vtable'], 16) + slide
    family = {int(addr, 16)+slide for addr in fixture['bindings'].values()}
    slots = fixture['slots']
    family_count = 0
    for index, (address, diversity) in enumerate(slots):
        current = fixups.get(base + 8*index)
        if not current or current[1:] != (1, 0, int(diversity, 16), 1):
            raise ValueError(f'incompatible IOAESAccelerator slot metadata at {index}')
        expected = int(address, 16)+slide
        if expected in family:
            family_count += 1
            if current[0] != expected:
                raise ValueError(f'IOCryptoAcceleratorFamily target mismatch at {index}')
    if not family_count:
        raise ValueError('missing family methods')
    return dict(metadata_slots=len(slots), family_targets=family_count,
                other_targets_excluded=len(slots)-family_count)


def provider_check(usb, kit):
    from ci_usb import require, sha
    from prelink import CACHE_SHA, PROFILE, select_kit
    if not kit:
        raise ValueError('matching XnuPrelink required')
    select_kit(kit)
    from kc_image import Image
    from collection import KERNEL, check_collection
    fixture = json.loads((LIBRARY/'UniXNU-sheng/scripts/software-aes-26C5035r.json').read_text(encoding='utf-8'))
    meta = json.loads((usb/'build.json').read_text(encoding='utf-8'))
    require(meta['profile'] == PROFILE == 'macos-27.3-26C5035r' and meta['page_size'] == 16384 and
            meta['inputs']['kernelcache_sha256'] == CACHE_SHA == fixture['kernelcache_sha256'],
            'different system profile, granule or kernelcache')
    path = usb/'EFI/UniXNU/Payloads/kernel.macho'
    require(sha(path) == meta['sha256'], 'collection digest mismatch')
    data = path.read_bytes()
    check_collection(data, meta['members'])
    kc = Image(data)
    require('com.apple.iokit.IOCryptoAcceleratorFamily' in kc.entries, 'missing parent family')
    kernel = Image(data, kc.entries[KERNEL][1])
    symbols = {name for names in kernel.symbols().values() for name in names}
    return dict(kernel_sha256=meta['sha256'], kernelcache_sha256=CACHE_SHA,
                native_aes_vtable='__ZTV9NativeAES' in symbols,
                **compare_slots(fixture, kc.fixups()))
