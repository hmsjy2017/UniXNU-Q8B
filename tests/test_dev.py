"""Host-only tests for the development CLI. No staged packages required."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import dev
import devlog


START = """_IOFindBSDRoot x0=0x1000
_mdevstrategy x0=0x123
_vfs_mountroot returned x0=0x0
_load_init_program_at_path returned x0=0x2
/sbin/launchd x0=0xabc
_vn_rdwr returned x0=0x0
_load_dylinker x0=0x42
"""
MACHO = START + """_namei returned x0=0x2
_load_dylinker returned x0=0x8
_os_reason_create namespace=9 code=0x1
PID 1 SIGKILL panic x0=0x4321
PASS  expected SIGKILL
"""
RESTORE = START + """_namei returned x0=0x0
_query_trust_cache_with_length returned x0=0x38
_os_reason_create namespace=3 code=0x1
_mac_vnode_check_signature returned x0=0x1
_load_dylinker returned x0=0x0
_load_machfile returned x0=0x0
_os_reason_create namespace=9 code=0x8
PID 1 SIGKILL panic x0=0x4321
PASS  expected SIGKILL
EL1 startup observed, no EL0 block observed in the low 48-bit address range
"""


class Logs(unittest.TestCase):
    def test_control_is_not_a_boot(self):
        trace = devlog.analyze(RESTORE)
        self.assertTrue(trace['pass_marker'])
        self.assertEqual(trace['first_nonzero'], dict(event='_mac_vnode_check_signature', code=1, line=11))
        facts = trace['observations']
        self.assertNotIn('init_exec', facts)
        self.assertEqual(facts['exec_reason'], '9/0x8')
        self.assertEqual(facts['cache_results'], [56])
        self.assertEqual(facts['el0'], 'not_observed')
        self.assertEqual(devlog.analyze(MACHO)['observations']['el0'], 'unknown')

    def test_delta(self):
        old = devlog.analyze(MACHO)
        new = devlog.analyze(RESTORE)
        diff = devlog.compare(old, new)
        self.assertEqual(diff['trend'], 'advanced')
        self.assertEqual(diff['changes']['dyld_lookup'], {'before': 2, 'after': 0})
        self.assertEqual(devlog.compare(new, old)['trend'], 'fewer_milestones')
        self.assertEqual(devlog.compare(old, devlog.analyze(MACHO.replace('0xabc', '0xff')))['changes'], {})
        cut = devlog.analyze(START)
        self.assertEqual(devlog.compare(new, cut)['trend'], 'inconclusive')
        self.assertEqual(devlog.compare(cut, cut)['trend'], 'inconclusive')

    def test_el0_and_noisy_calls(self):
        trace = devlog.analyze(START + '_load_init_program_at_path returned x0=0x0\n'
                               'EL0 pc=0x123\nEL0 pc=0x222\n_open x0=0x4\n_open x0=0x4\n'
                               '_write x0=0x4\nPASS  dyld\n')
        self.assertEqual(trace['observations']['syscalls'], ['_open', '_write'])
        self.assertEqual(trace['milestones'][-2:], ['init_exec', 'el0'])
        self.assertIsNone(trace['first_nonzero'])

    def test_invalid_or_mixed_logs(self):
        for text in ('', 'PASS  EL0 observed\n', MACHO+START, MACHO+MACHO):
            with self.subTest(text=text), self.assertRaises(ValueError):
                devlog.analyze(text)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'old.log'
            path.write_text(MACHO, encoding='utf-16')
            self.assertEqual(devlog.read_log(path), devlog.analyze(MACHO))


class Development(unittest.TestCase):
    def test_cli_json(self):
        cmd = [sys.executable, '-B', str(ROOT/'scripts/dev.py')]
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([*cmd, 'context', '--json'], cwd=tmp, capture_output=True, check=True)
            payload = json.loads(result.stdout)
            self.assertEqual(payload['board']['name'], 'q8b')
            self.assertIn('hardware', payload['documented'])
            self.assertIn('qemu', payload['documented'])
            self.assertIn('P0', payload['todo'])
            bad = subprocess.run([*cmd, '--json', 'diagnose', 'missing.log'], cwd=tmp, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(json.loads(bad.stdout)['ok'])

    def test_doctor_missing_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = dev.doctor(dev.environment(), {'empty': Path(tmp)}, None, ['empty'])
            self.assertFalse(result['ok'])
            self.assertFalse(result['packages']['empty']['ok'])
            self.assertIn('kit', result['missing'])

    def test_doctor_checks_actual_tree_even_with_matching_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            base = path/'EFI/UniXNU'
            (base/'Payloads').mkdir(parents=True)
            (base/'unixnu.toml').write_text('[[entry]]\n[[entry]]\npath="Payloads/kernel.macho"\n'
                                            'initrd="Payloads/blank-md0.img"\n')
            for file in ('kernel.macho', 'kernel.macho.adt', 'blank-md0.img'):
                (base/'Payloads'/file).touch()
            for digest, error in [('wrong', 'digest'), (hashlib.sha256(b'').hexdigest(), 'unpack')]:
                meta = dict(md0_probe=True, package_version='test', adt_sha256=digest)
                (path/'build.json').write_text(json.dumps(meta))
                result = dev.doctor(dev.environment(), {'blank': path}, path, ['blank'])
                self.assertFalse(result['ok'])
                self.assertIn(error, result['packages']['blank']['error'])

    def test_doctor_swapped_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/'build.json').write_text('{"package_version":"0.9.0-beta.4"}')
            (path/'EFI/UniXNU').mkdir(parents=True)
            (path/'EFI/UniXNU/unixnu.toml').write_text('[[entry]]\n[[entry]]\n')
            result = dev.doctor(dev.environment(), {'static': path}, path, ['static'])
            self.assertFalse(result['ok'])
            self.assertIn('expected', result['packages']['static']['error'])

    def test_continue_on_failure_and_history(self):
        def run(cmd, log, env):
            if log.stem == 'empty':
                log.write_text('ValueError: missing package\n')
                return 1
            log.write_text(RESTORE)
            return 0

        with tempfile.TemporaryDirectory() as tmp, patch.object(dev, 'RUNS', Path(tmp)), \
                patch.object(dev, 'execute', run), patch.object(dev, 'git_state', return_value=None):
            paths = dev.packages([])
            first = dev.run_suite(['empty', 'restore'], {}, paths, Path(tmp), True)
            self.assertFalse(first['ok'])
            self.assertEqual(first['results']['empty']['error'], 'ValueError: missing package')
            self.assertTrue(first['results']['restore']['ok'])
            second = dev.run_suite(['restore'], {}, paths, Path(tmp), True)
            self.assertTrue(second['ok'])
            self.assertNotEqual(first['directory'], second['directory'])
            self.assertEqual(second['results']['restore']['comparison']['trend'], 'unchanged')
            self.assertEqual(dev.diff([], 'restore')['trend'], 'unchanged')

    def test_runner_exit_and_pass_both_required(self):
        for code, text in ((0, START), (1, MACHO), (0, 'PASS  fabricated\n')):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(dev, 'RUNS', Path(tmp)), patch.object(dev, 'execute', return_value=code):
                path = Path(tmp)
                (path/'macho.log').write_text(text)
                self.assertFalse(dev.run_case('macho', path, {}, dev.packages([]), path)['ok'])
