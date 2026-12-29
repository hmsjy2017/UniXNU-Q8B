#!/usr/bin/env python3
"""Local Q8B development loop. All generated data stays under out/dev/."""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

from devlog import compare, read_log
import references

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT/'out/dev'
CASES = {
    'blank': ('out/v08/md0-rebuilt', ''),
    'empty': ('out/v09/usb', '--apfs'),
    'lookup': ('out/v09/beta2/usb', '--file-probe'),
    'macho': ('out/v09/beta3/usb', '--macho-probe'),
    'restore': ('out/v09/beta4/usb', '--restore-probe'),
    'static': ('out/v09/beta5/usb', '--static-probe'),
    'ignition': ('out/v09/beta5/usb', ''),
}
CURRENT = 'static'


def display(path):
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def environment():
    env = dict(os.environ, PYTHONUTF8='1')
    up = ROOT/'out/UniXNU'
    env.setdefault('UNIXNU', str(up if up.is_dir() else ROOT.parent/'UniXNU'))
    env['UNIXNU'] = str(Path(env['UNIXNU']).resolve())
    tools = ROOT/'out/ucrt64/bin'
    if tools.is_dir():
        env['PATH'] = str(tools) + os.pathsep + env.get('PATH', '')
    return env


def find_kit(env, override):
    from prelink import select_kit
    choices = [override.resolve()] if override else [
        Path(env['UNIXNU'])/'kits/XnuPrelink', *sorted((ROOT/'out').glob('XnuPrelink-*'))]
    for path in choices:
        try:
            select_kit(path)
        except (OSError, ValueError):
            continue
        sys.path.pop(0)  # select_kit prepends the verified directory for imports.
        return path
    return None


def git_state():
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=ROOT, stderr=subprocess.DEVNULL,
                                       encoding='utf-8', errors='replace').rstrip()
    try:
        lines = git('status', '--porcelain=v1', '--branch').splitlines()
        return dict(head=git('rev-parse', 'HEAD'), branch=lines[0][3:], changes=lines[1:])
    except (OSError, subprocess.CalledProcessError):
        return None


def reports():
    for path in sorted(RUNS.glob('*/summary.json'), reverse=True):
        try:
            report = json.loads(path.read_text(encoding='utf-8'))
        except (ValueError, OSError):
            continue
        if isinstance(report, dict) and report.get('schema_version') == 1 and isinstance(report.get('results'), dict):
            yield report


def history(case):
    for report in reports():
        result = report['results'].get(case)
        if isinstance(result, dict) and isinstance(result.get('log'), str):
            yield result


def context():
    board = tomllib.loads((ROOT/'board.toml').read_text(encoding='utf-8'))
    port = tomllib.loads((ROOT/'porting.toml').read_text(encoding='utf-8'))
    status = (ROOT/'STATUS.md').read_text(encoding='utf-8')
    todo, latest = {}, {}
    priority = None
    for line in status.splitlines():
        if line.startswith('## '):
            priority = None
        if match := re.match(r'^### (P\d+)\b', line):
            priority = match[1]
            todo.setdefault(priority, [])
        if priority and line.startswith('- [ ] '):
            todo[priority].append(line[6:])
        if line.startswith('| 最新'):
            key, value = line.strip('| ').split(' | ', 1)
            kind, _, version = key.partition(' · ')
            field = {'最新实机': 'hardware', '最新模拟': 'qemu', '最新测试包': 'package'}.get(kind, kind)
            latest[field] = dict(version=version, summary=value)
    goal = next((s.replace('**', '') for s in status.splitlines() if s.startswith('**')), None)
    if not goal or not {'hardware', 'qemu', 'package'} <= latest.keys() or 'P0' not in todo:
        raise ValueError('STATUS.md format changed, check goal, latest rows and P0 tasks')
    runs = {}
    for report in reports():
        for name, row in report['results'].items():
            if name in runs or name not in ('unit', *CASES) or not isinstance(row, dict) or 'log' not in row:
                continue
            facts = row.get('trace', {}).get('observations', {})
            runs[name] = {k: row[k] for k in ('ok', 'log', 'error', 'seconds', 'tests') if k in row}
            runs[name]['head'] = (report.get('git') or {}).get('head')
            runs[name]['trend'] = row.get('comparison', {}).get('trend')
            if facts:
                runs[name].update(el0=facts['el0'], exec_reason=facts.get('exec_reason'),
                                  milestones=row['trace']['milestones'])
        if len(runs) == len(CASES) + 1:
            break
    provider = None
    for path in sorted(RUNS.glob('*/provider.json'), reverse=True):
        try:
            report = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(report, dict) or report.get('schema_version') != 1:
                continue
            provider = dict(report=display(path), ok=report['ok'],
                            controls={k: v['ok'] for k, v in report['controls'].items()})
            break
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            continue
    system = None
    service_runs = {}
    for path in sorted(RUNS.glob('*/system.json'), reverse=True):
        try:
            report = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(report, dict) or report.get('schema_version') != 1:
                continue
            sample = {k: report[k] for k in ('goal', 'ok', 'report', 'error', 'sample_seconds', 'dyld_el0', 'launchd_main',
                      'service_processes', 'stop', 'image4_gate_entered', 'image4_gate_returned',
                      'aes_instances', 'provider', 'collection', 'service_image_sha256', 'ignition_handler_entered',
                      'ignition_handler_returned', 'ignition_sleep_ms', 'ignition_result', 'provider_status',
                      'image4_events') if k in report}
            sample['head'] = (report.get('git') or {}).get('head')
            if system is None:
                system = sample
            if (sample.get('goal') == 'syslogd' and sample.get('provider') in ('software', 'bad-kat')
                    and sample.get('service_image_sha256')):
                service_runs.setdefault(sample['provider'], sample)
                if len(service_runs) == 2:
                    break
        except (OSError, ValueError, AttributeError):
            continue
    return dict(board=board['board'], page_size=board['arch']['page_size'], git=git_state(),
                goal=goal, documented=latest, todo=todo,
                areas={area['id']: area['status'] for area in port['area']},
                references=references.inventory(compact=True), last_system=system, last_provider=provider,
                last_syslogd=service_runs,
                last_local_runs=runs, sources=['STATUS.md', 'porting.toml', 'board.toml', 'references.toml', 'out/dev'])


def packages(overrides):
    paths = {name: ROOT/path for name, (path, _) in CASES.items()}
    for spec in overrides:
        name, _, path = spec.partition('=')
        if name not in CASES or not path:
            raise ValueError('expected --usb CASE=PATH')
        paths[name] = Path(path).resolve()
    return paths


def doctor(env, paths, kit, cases):
    import apfs_probe
    from ci_usb import MD0_PATH
    from report import root_policy
    import hashlib
    import struct
    qemu = shutil.which('qemu-system-aarch64', path=env['PATH'])
    tools = dict(python=sys.version.split()[0], qemu=qemu, kit=display(kit) if kit else None,
                 dtc=shutil.which('dtc', path=env['PATH']), unixnu=env['UNIXNU'])
    checks = {}
    for name in cases:
        path = paths[name]
        try:
            meta = json.loads((path/'build.json').read_text(encoding='utf-8'))
            base = path/'EFI/UniXNU'
            entry = tomllib.loads((base/'unixnu.toml').read_text(encoding='utf-8'))['entry'][1]
            probe = apfs_probe.STATIC if name == 'ignition' else getattr(apfs_probe, name.upper(), None)
            if probe and meta['package_version'] != probe.version:
                raise ValueError(f'expected {probe.version} for {name}')
            if entry['path'] != 'Payloads/kernel.macho' or entry['initrd'] != (probe.path if probe else MD0_PATH):
                raise ValueError('wrong kernel or RAM disk path')
            files = [entry['path'], entry['path']+'.adt', entry['initrd']]
            if probe == apfs_probe.STATIC:
                files.append(entry['path']+'.trustcache')
            elif (base/(entry['path']+'.trustcache')).exists():
                raise ValueError('unexpected trust cache')
            missing = [f for f in files if not (base/f).is_file()]
            if missing or meta.get('md0_probe') is not True:
                raise ValueError(f'invalid md0 package or missing files {missing}')
            tree = (base/(entry['path']+'.adt')).read_bytes()
            if hashlib.sha256(tree).hexdigest() != meta['adt_sha256']:
                raise ValueError('package ADT digest mismatch')
            strict = root_policy(tree, archived='lp_sip1' not in meta)
            if meta.get('lp_sip1', 0) != 0:
                raise ValueError('unexpected package lp-sip1')
            checks[name] = dict(path=display(path), version=meta['package_version'], ok=True,
                                archived_csr_adjustment=tree != strict)
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, struct.error) as exc:
            checks[name] = dict(path=display(path), ok=False, error=str(exc))
    missing = [key for key in ('qemu', 'kit') if not tools[key]]
    return dict(ok=not missing and all(c['ok'] for c in checks.values()),
                tools=tools, missing=missing, packages=checks)


def execute(cmd, log, env, timeout=180):
    with log.open('wb') as stream:
        try:
            return subprocess.run([sys.executable, '-B', *cmd], cwd=ROOT, env=env,
                                  stdout=stream, stderr=subprocess.STDOUT, timeout=timeout).returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            stream.write(f'\nERROR: {exc}\n'.encode())
            return 1


def run_case(name, folder, env, paths, kit):
    log = folder/f'{name}.log'
    start = time.monotonic()
    if name == 'unit':
        cmd = ['-m', 'unittest', 'discover', '-s', 'tests', '-v', '-b']
    else:
        flag = CASES[name][1]
        runner = 'tests/qemu_ignition.py' if name == 'ignition' else 'tests/qemu_md0.py'
        cmd = [runner, str(paths[name]), *([flag] if flag else []), '--kit', str(kit)]
    if name != 'unit' and not kit:
        log.write_text('ERROR: no matching XnuPrelink, check --kit\n', encoding='utf-8')
        code = 1
    else:
        code = execute(cmd, log, env)
    result = dict(ok=code == 0, exit_code=code, log=display(log),
                  seconds=round(time.monotonic()-start, 3), error=None)
    if name == 'unit':
        text = log.read_text(encoding='utf-8', errors='replace')
        match = re.search(r'^Ran (\d+) tests?', text, re.M)
        result['tests'] = int(match[1]) if match else 0
        result['ok'] = result['ok'] and result['tests'] > 0
        if not result['ok']:
            result['error'] = next((s for s in text.splitlines() if s.startswith(('FAIL:', 'ERROR:'))),
                                   text.strip()[-400:] or 'no tests ran')
        return result
    result['usb'] = display(paths[name])
    try:
        trace = result['trace'] = read_log(log)
        result['ok'] = result['ok'] and trace['pass_marker'] and 'md0_io' in trace['milestones'] and not trace['error']
        if not result['ok']:
            result['error'] = trace['error'] or f'runner exit {code}, control not confirmed'
        previous = next(history(name), None)
        if previous:
            try:
                before = read_log(ROOT/previous['log'])
                result['comparison'] = dict(previous=previous['log'], **compare(before, trace))
            except (OSError, ValueError) as exc:
                result['comparison'] = dict(previous=previous['log'], trend='inconclusive', error=str(exc))
    except (OSError, ValueError) as exc:
        result.update(ok=False, error=str(exc))
    return result


def run_suite(names, env, paths, kit, quiet):
    folder = RUNS/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    folder.mkdir(parents=True)
    results = {}
    report = dict(schema_version=1, git=git_state(), directory=display(folder), results=results,
                  kit=display(kit) if kit else None)
    for name in names:
        result = results[name] = run_case(name, folder, env, paths, kit)
        if not quiet:
            facts = result.get('trace', {}).get('observations', {})
            detail = [f'{k}={facts[k]}' for k in ('mount', 'init_exec', 'exec_reason', 'el0')
                      if k in facts and facts[k] != 'unknown']
            if 'tests' in result:
                detail.append(f"{result['tests']} tests")
            print(f"{name:8} {'PASS' if result['ok'] else 'FAIL'} {result['seconds']:6.2f}s",
                  *detail, result['error'] or result.get('comparison', {}).get('trend', ''), file=sys.stderr)
    report['ok'] = all(row['ok'] for row in results.values())
    temp = folder/'summary.tmp'
    temp.write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    temp.rename(folder/'summary.json')
    return report


def diff(logs, case):
    if not logs:
        rows = history(case)
        new, old = next(rows, None), next(rows, None)
        if not old:
            raise ValueError(f'need two completed {case} runs or two explicit log paths')
        logs = [ROOT/old['log'], ROOT/new['log']]
    if len(logs) != 2:
        raise ValueError('provide both BEFORE and AFTER logs')
    return dict(logs=list(map(display, logs)), **compare(*map(read_log, logs)))


def board_probe(args, env):
    from image4_probe import archive
    kit = find_kit(env, args.kit)
    if not kit:
        raise ValueError('no matching XnuPrelink, check --kit')
    folder = RUNS/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    folder.mkdir(parents=True)
    log = folder/'software-service.log'
    report = dict(ok=False, git=git_state(), directory=display(folder), log=display(log))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        usb = Path(tmp)/'usb'
        if execute(['scripts/image4_probe.py', str(args.candidate.resolve()), str(usb)],
                   folder/'stage.log', env):
            raise ValueError('staging failed, see '+display(folder/'stage.log'))
        if execute(['tests/qemu_provider.py', '--board', '--usb', str(usb), '--kit', str(kit)], log, env):
            raise ValueError('unexpected QEMU outcome, see '+display(log))
        if 'Image4 csr_config=0' not in log.read_text().splitlines():
            raise ValueError('expected CSR zero')
        package = Path(tmp)/'Q8B-v0.9.0-beta.6-Image4-965cdd9-md0-UUID-USB.zip'
        digest = archive(usb, package)
        usb.rename(folder/'usb')
        package.rename(folder/package.name)
        report.update(ok=True, archive=display(folder/package.name), sha256=digest,
                      qemu='Image4 magazine panic 7', hardware_verified=False)
    (folder/'board.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return report


def provider_run(args, env):
    """Compare both KAT variants with and without the original Image4 personality."""
    kit = find_kit(env, args.kit)
    if not kit:
        raise ValueError('no matching XnuPrelink, check --kit')
    folder = RUNS/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    folder.mkdir(parents=True)
    report = dict(schema_version=1, git=git_state(), directory=display(folder), ok=True, controls={})
    for suffix in ('', '-service'):
        for variant in ('bad-kat', 'software'):
            label = variant+suffix
            path = args.directory.resolve()/label
            meta = json.loads((path/'build.json').read_bytes())
            if meta['provider'] != variant or meta.get('image4_service', False) != bool(suffix):
                raise ValueError('wrong comparison input '+label)
            log = folder/(label+'.log')
            code = execute(['tests/qemu_provider.py', str(path), '--usb', str(args.usb.resolve()),
                            '--kit', str(kit)], log, env, timeout=150)
            report['controls'][label] = dict(ok=code == 0, log=display(log), sha256=meta['sha256'])
            report['ok'] &= code == 0
    if report['ok']:
        report['comparisons'] = [diff([folder/(a+'.log'), folder/(b+'.log')], CURRENT)
                                 for a, b in [('bad-kat', 'software'), ('software', 'software-service'),
                                              ('bad-kat', 'bad-kat-service')]]
    (folder/'provider.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return report


def system_result(observation, goal):
    if observation['stop'] != 'sample_end':
        return 'unexpected stop: ' + observation['stop']
    if not observation['dyld_el0']:
        return 'dyld entry not observed'
    if goal != 'observe' and not observation['launchd_main']:
        return 'launchd main not observed in the sample'
    if goal == 'services' and not observation['service_processes']:
        return 'no tracked service process observed'
    if goal == 'syslogd' and not any(p['name'] == 'syslogd' for p in observation['service_processes']):
        return 'syslogd not observed in the final process list'
    return None


def system_run(args, env):
    if args.goal == 'syslogd' and not args.service_image:
        raise ValueError('syslogd requires --service-image')
    if not 1 <= args.seconds <= 300:
        raise ValueError('sample duration must be 1..300 seconds')
    kit = find_kit(env, args.kit)
    if not kit:
        raise ValueError('no matching XnuPrelink, check --kit')
    folder = RUNS/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    folder.mkdir(parents=True)
    log = folder/'system.log'
    cmd = ['tests/qemu_system.py', str(args.usb.resolve()), '--kit', str(kit),
           '--tree', str(args.tree.resolve()), '--seconds', str(args.seconds)]
    if args.candidate:
        cmd.extend(['--candidate', str(args.candidate.resolve())])
    if args.service_image:
        cmd.extend(['--service-image', str(args.service_image.resolve())])
    report = dict(schema_version=1, goal=args.goal, git=git_state(), usb=display(args.usb.resolve()),
                  log=display(log), report=display(folder/'system.json'))
    if args.service_image:
        report['service_image'] = display(args.service_image.resolve())
    if args.candidate:
        report['candidate'] = display(args.candidate.resolve())
    code = execute(cmd, log, env, timeout=args.seconds+150)
    output = log.read_text(encoding='utf-8', errors='replace').strip()
    if code:
        report['error'] = output[-500:] or f'system runner exit {code}'
    else:
        # QEMU can issue a warning on stderr before the runner's final JSON line.
        try:
            observation = json.loads(output.splitlines()[-1])
            report['error'] = system_result(observation, args.goal)
            report.update(observation)
        except (IndexError, KeyError, TypeError, ValueError):
            report['error'] = 'invalid system runner output: ' + output[-500:]
    report['ok'] = report['error'] is None
    temp = folder/'system.tmp'
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    temp.rename(folder/'system.json')
    return report


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='emit one compact JSON object')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('context', aliases=['status'], help='project facts, open tasks and local history')
    refs = commands.add_parser('refs', help='compare pinned ports with Q8B, offline')
    refs.add_argument('--topic', choices=references.TOPICS)
    compare_inputs = refs.add_mutually_exclusive_group()
    compare_inputs.add_argument('--collection', type=Path, metavar='USB', help='check sheng family metadata against a staged Q8B package')
    compare_inputs.add_argument('--restore', type=Path, metavar='DIR', help='audit the original syslogd job and caches offline')
    refs.add_argument('--kit', type=Path)
    refs.add_argument('--check', action='store_true', help='require matching revisions, clean tracked files and paths')
    volumes = commands.add_parser('volumes', help='check sheng reference signatures and optional logical images')
    volumes.add_argument('--progress', action='store_true', help='report per-stream bytes, speed and ETA on stderr')
    volumes.add_argument('--roundtrip', type=Path, metavar='DIR', help='assemble and read back a temporary SHNGROOT v2 file')
    volumes.add_argument('--userdata', type=Path, help='read-only SHNGROOT image with OS and SystemOS')
    volumes.add_argument('--seals', action='store_true', help='also compare individual APFS trees with original signed root components')
    volumes.add_argument('--os', type=Path)
    volumes.add_argument('--systemos', type=Path)
    volumes.add_argument('--app', type=Path)
    tickets = commands.add_parser('image4', help='audit original tickets against a distinct Q8B collection')
    tickets.add_argument('candidate', type=Path, help='collection directory or staged beta.6 USB root')
    tickets.add_argument('--fetch', action='store_true', help='fetch tickets, original components and the 79 MB canonical metadata from the pinned IPSW')
    commands.add_parser('firmware-probe', help='build, boot and package the read-only ARM64 UEFI inventory')
    board = commands.add_parser('board-probe', help='stage and QEMU-check a local beta.6 Image4 USB diagnostic')
    board.add_argument('candidate', type=Path, help='pinned software-service directory')
    board.add_argument('--kit', type=Path)
    provider = commands.add_parser('provider', help='run the four QEMU-only provider controls')
    provider.add_argument('directory', type=Path)
    provider.add_argument('--kit', type=Path)
    provider.add_argument('--usb', type=Path, default=ROOT/CASES['static'][0])
    system = commands.add_parser('system', help='observe dyld, launchd LC_MAIN and service processes in QEMU')
    system.add_argument('--goal', choices=('observe', 'main', 'services', 'syslogd'), default='main')
    system.add_argument('--service-image', type=Path, help='verify and use the isolated 62-file syslogd volume')
    system.add_argument('--seconds', type=int, default=30)
    system.add_argument('--kit', type=Path)
    system.add_argument('--candidate', type=Path, help='verified software provider collection directory')
    system.add_argument('--usb', type=Path, default=ROOT/CASES['static'][0])
    system.add_argument('--tree', type=Path, default=ROOT/'out/v09/beta4/verified')
    commands.add_parser('test', help='run repository unit tests')
    commands.add_parser('diagnose', help='extract milestones from one QEMU log').add_argument('log', type=Path)
    delta = commands.add_parser('diff', help='compare two logs or the last two runs of one case')
    delta.add_argument('logs', nargs='*', type=Path)
    delta.add_argument('--case', choices=CASES, default=CURRENT)
    for action in ('doctor', 'boot', 'regress'):
        help_text = {'boot': f'one QEMU control (default {CURRENT})',
                     'regress': 'unit tests and QEMU controls', 'doctor': 'check tools and packages'}
        cmd = commands.add_parser(action, help=help_text[action])
        cmd.add_argument('--usb', action='append', default=[], metavar='CASE=PATH')
        cmd.add_argument('--kit', type=Path)
        if action == 'boot':
            cmd.add_argument('case', nargs='?', choices=CASES, default=CURRENT)
        else:
            cmd.add_argument('--case', choices=CASES, action='append', help='repeat to select a subset (default all)')
    for cmd in set(commands.choices.values()):
        cmd.add_argument('--json', action='store_true', default=argparse.SUPPRESS)
    return parser.parse_args()


def dispatch(args):
    if args.command == 'volumes':
        import volume_policies
        return volume_policies.compare(Path(environment()['UNIXNU']),
                                       {r: getattr(args, r.lower()) for r in volume_policies.ROLES},
                                       args.userdata, seals=args.seals, scratch=args.roundtrip, progress=args.progress)
    if args.command == 'image4':
        import image4_inputs
        return image4_inputs.audit(args.candidate, Path(environment()['UNIXNU']) if args.fetch else None)
    if args.command == 'firmware-probe':
        import firmware_probe
        folder = RUNS/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        return firmware_probe.run(ROOT, folder, git_state())
    if args.command == 'board-probe':
        return board_probe(args, environment())
    if args.command == 'provider':
        return provider_run(args, environment())
    if args.command == 'refs':
        if args.collection and args.topic not in (None, 'kernel'):
            raise ValueError('--collection requires the kernel topic')
        if args.restore and args.topic not in (None, 'services'):
            raise ValueError('--restore requires the services topic')
        topic = 'kernel' if args.collection else 'services' if args.restore else args.topic
        data = references.inventory(topic, args.check or bool(args.collection))
        if args.collection and data['ok']:
            data['provider_check'] = references.provider_check(args.collection, find_kit(environment(), args.kit))
        if args.restore and data.get('ok', True):
            data['service_check'] = references.service_check(args.restore)
        return data
    if args.command == 'system':
        return system_run(args, environment())
    if args.command in ('context', 'status'):
        return context()
    if args.command == 'diagnose':
        return read_log(args.log)
    if args.command == 'diff':
        return diff(args.logs, args.case)
    env = environment()
    if args.command == 'test':
        return run_suite(['unit'], env, {}, None, args.json)
    paths = packages(args.usb)
    kit = find_kit(env, args.kit)
    if args.command == 'boot':
        names = [args.case]
    else:
        names = list(dict.fromkeys(args.case or CASES))
        if args.command == 'doctor':
            return doctor(env, paths, kit, names)
        names.insert(0, 'unit')
    return run_suite(names, env, paths, kit, args.json)


if __name__ == '__main__':
    args = cli()
    try:
        data = dispatch(args)
    except (ValueError, OSError, KeyError) as exc:
        data = dict(ok=False, error=str(exc))
    output = dict(schema_version=1, command=args.command, ok=True)
    output.update(data)
    sys.stdout.reconfigure(encoding='utf-8')
    if args.json:
        print(json.dumps(output, ensure_ascii=False, separators=(',', ':')))
    elif 'results' in data:
        print('Report', data['directory']+'/summary.json')
    elif 'changes' in data:
        print(data['trend'], *data['logs'])
        for key, change in data['changes'].items():
            print(f"  {key:18} {change['before']} -> {change['after']}")
    else:
        print(json.dumps(output, ensure_ascii=False, indent=2))
    sys.exit(0 if output['ok'] else 1)
