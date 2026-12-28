"""Offline tests, no reference checkouts or Apple binaries required."""
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import qemu_system as system
import dev
import references


class Library(unittest.TestCase):
    def test_index(self):
        catalog = references.load()
        self.assertEqual(set(catalog['projects']), {'qemu', 'recovery', 'sheng'})
        self.assertEqual(catalog['profile'], system.PROFILE)
        self.assertEqual(catalog['page_size'], system.PAGE)
        for area in catalog['topics'].values():
            for local in area['local']:
                self.assertTrue((references.ROOT/local).is_file(), local)
            self.assertTrue(area['reuse'] and area['requires'])
            for name in catalog['projects']:
                self.assertTrue(area[name]['finding'] and area[name]['paths'])
                for source in area[name]['paths']:
                    self.assertNotIn('..', Path(source).parts)
                    self.assertFalse(Path(source).is_absolute())

    def test_offline_context_and_strict_check(self):
        catalog = references.load()
        with tempfile.TemporaryDirectory() as tmp, patch.object(references, 'ROOT', Path(tmp)), \
                patch.object(references, 'LIBRARY', Path(tmp)/'out/references'), \
                patch.object(references, 'load', return_value=catalog):
            info = references.inventory('launchd', check=True)
            self.assertFalse(info['ok'])
            self.assertEqual(list(info['topics']), ['launchd'])
            self.assertEqual(info['projects']['qemu']['state'], 'missing')
            self.assertIn('services', references.inventory(compact=True)['topics'])

    def test_wrong_revision(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(references, 'ROOT', Path(tmp)), \
                patch.object(references, 'LIBRARY', Path(tmp)), \
                patch.object(references.subprocess, 'check_output', return_value='a'*40):
            (Path(tmp)/'Example/.git').mkdir(parents=True)
            status = references.checkout({'repo': 'test/Example', 'revision': 'b'*40}, [], False)
            self.assertEqual(status['state'], 'different_revision')

    def test_family_metadata(self):
        fixture = dict(collection_slide='0x1000', vtable='0x100',
                       bindings={'family': '0x30'}, slots=[['0x30', '1'], ['0x40', '2']])
        fixups = {0x1100: (0x1030, 1, 0, 1, 1), 0x1108: (0x9000, 1, 0, 2, 1)}
        report = references.compare_slots(fixture, fixups)
        self.assertEqual(report['family_targets'], 1)
        self.assertEqual(report['other_targets_excluded'], 1)
        for slot in ((0x1034, 1, 0, 1, 1), (0x1030, 1, 0, 2, 1), None):
            with self.assertRaises(ValueError):
                references.compare_slots(fixture, {**fixups, 0x1100: slot})

    def test_static_entries(self):
        bundle = struct.pack('<III16xI20sBBBB', 1, 8, 2, 1, b'x'*20, 2, 1, 0, 0)
        self.assertEqual(references.static_entries(bundle), {(b'x'*20, 2)})
        for bad in (b'', bundle[:-1], bundle+b'0', bundle[:8]+bytes(4)+bundle[12:]):
            with self.assertRaises(ValueError):
                references.static_entries(bad)

    def test_service_audit(self):
        spec = dict(Label='com.apple.syslogd', ProgramArguments=['/usr/sbin/syslogd'],
                    KeepAlive=True, MachServices={'com.apple.system.logger': True})
        with patch('restore_probe.component'), patch('restore_probe.cache_entries'), \
                patch('restore_probe.static_bundle'), patch.object(references, 'static_entries'), \
                patch('restore_probe.dependencies', return_value=({'usr/lib/dyld', 'absent'}, 20)) as audit, \
                patch.object(references.subprocess, 'check_output') as read:
            read.side_effect = [plistlib.dumps(spec), b'program', plistlib.dumps(dict(spec, KeepAlive=False))]
            result = references.service_check(Path('.'))
            self.assertEqual(audit.call_count, 2)
            self.assertEqual(result['missing_dependencies'], ['absent'])
            self.assertIn('usr/sbin/syslogd', result['missing_from_md0'])
            self.assertIn('syslogd', system.SERVICES)
            with self.assertRaisesRegex(ValueError, 'unexpected syslogd job'):
                references.service_check(Path('.'))


class System(unittest.TestCase):
    def test_main_entry(self):
        image = bytearray(256)
        struct.pack_into('<6I', image, 0, 0xfeedfacf, 0x100000c, 0x80000002, 2, 2, 96)
        struct.pack_into('<II16s4QII', image, 32, 0x19, 72, b'__TEXT', 1 << 32, 256, 0, 256, 5, 5)
        struct.pack_into('<IIQQ', image, 104, 0x80000028, 24, 160, 0)
        fat = struct.pack('>7I', 0xcafebabe, 2, 0x100000c, 0x80000002, 48, 256, 0) + bytes(20)
        self.assertEqual(system.main_offset(system.arm64e(fat+image, 2)), 160)
        with self.assertRaises(ValueError):
            system.arm64e(fat+image, 7)
        for value in (4, 161, 252, 1 << 48):
            struct.pack_into('<Q', image, 112, value)
            with self.assertRaises(ValueError):
                system.main_offset(image)
        struct.pack_into('<I', image, 108, 0)
        with self.assertRaises(ValueError):
            system.main_offset(image)

    def test_actual_instruction_required(self):
        cpu = Mock()
        code = bytes.fromhex('7f2303d5') + bytes(12)
        cpu.memory.return_value = code
        before = [0]*32+[0x1000, 0]
        after = system.REGS.pack(*([0]*32+[0x1004, 0])).hex()
        cpu.request.side_effect = ['T05', after]
        system.confirm_main(cpu, before, 0x1000, code)
        for pc, state in ((0x1004, 0), (0x1000, 4)):
            with self.assertRaises(ValueError):
                system.confirm_main(cpu, [0]*32+[pc, state], 0x1000, code)
        cpu.request.side_effect = ['T05', system.REGS.pack(*before).hex()]
        with self.assertRaises(ValueError):
            system.confirm_main(cpu, before, 0x1000, code)

    def test_exec_transition_and_cycle(self):
        old, new = 0xfffffff000010000, 0xfffffff000020000
        memory = {8: struct.pack('<Q', new), new: struct.pack('<Q', old), old: bytes(8)}
        for proc, name in ((old, b'init'), (new, b'launchd')):
            memory[proc+system.PID] = struct.pack('<iB', 1, 2)
            memory[proc+system.COMM] = name.ljust(17, b'\0')
        cpu = Mock()
        cpu.memory.side_effect = lambda addr, size: memory[addr][:size]
        rows = system.processes(cpu, 8, new)
        self.assertEqual([p['observed_init'] for p in rows], [True, False])
        with self.assertRaises(ValueError):
            system.processes(cpu, 8, old)
        memory[old] = struct.pack('<Q', new)
        with self.assertRaises(ValueError):
            system.processes(cpu, 8, new)

    def test_service_gate(self):
        sample = dict(stop='sample_end', dyld_el0=True, launchd_main=False, service_processes=[])
        self.assertIsNone(dev.system_result(sample, 'observe'))
        self.assertIn('main', dev.system_result(sample, 'main'))
        sample['launchd_main'] = True
        self.assertIsNone(dev.system_result(sample, 'main'))
        self.assertIn('service', dev.system_result(sample, 'services'))
        sample['service_processes'] = [{'name': 'logd', 'pid': 2}]
        self.assertIsNone(dev.system_result(sample, 'services'))
        sample['stop'] = 'panic'
        self.assertTrue(dev.system_result(sample, 'services'))
