"""Service volume and Image4 checks with synthetic data only."""
import struct
import unittest
from unittest.mock import Mock

import qemu_system as system
import syslogd_volume as volume
import dev


class ServiceVolume(unittest.TestCase):
    def test_listing(self):
        dirs = ['usr', 'usr/sbin', 'System', 'System/Library', 'System/Library/LaunchDaemons',
                'private', 'private/tmp', 'private/var', 'dev']
        entries = [(name, 'drwxr-xr-x') for name in dirs]
        entries.extend([(volume.PROGRAM, '-rwxr-xr-x'), (volume.JOB, '-rw-r--r--')])
        listing = '\n\n'.join(f'Path = {name}\nMode = {mode}\nUser ID = 0\nGroup ID = 0\nLinks = 1'
                              for name, mode in entries)
        volume.check_listing(listing, volume.PAIR)
        for bad in (listing.replace('User ID = 0', 'User ID = 1'), listing.replace('Links = 1', 'Links = 2'),
                    listing.replace('rw-r--r--', 'rwxr-xr-x'), listing.replace(volume.JOB, '../bad'),
                    listing+'\n\n'+listing, listing.split('\n\n')[0], listing+'\nSymbolic Link = symlink'):
            with self.assertRaises(ValueError):
                volume.check_listing(bad, volume.PAIR)

    def test_reject_wrong_pair(self):
        with self.assertRaisesRegex(ValueError, 'wrong restore job'):
            volume.overlay({volume.PROGRAM: b'changed', volume.JOB: b'changed'})

    def test_syslogd_goal(self):
        result = dict(stop='sample_end', dyld_el0=True, launchd_main=True,
                      service_processes=[dict(name='logd', pid=2)])
        self.assertIsNone(dev.system_result(result, 'services'))
        self.assertIn('syslogd', dev.system_result(result, 'syslogd'))
        result['service_processes'].append(dict(name='syslogd', pid=3))
        self.assertIsNone(dev.system_result(result, 'syslogd'))
        result['launchd_main'] = False
        self.assertIn('main', dev.system_result(result, 'syslogd'))

    def test_events(self):
        watch = {1: 'wait', 2: 'provider', 3: 'returned', 4: 'uncork', 5: 'signature'}
        def trace(seq):
            return ''.join(f'PC={pc:016x} X00=0000000000000001 X01=ffffffffffffffff X30=0000000000000003\n'
                           for pc in seq)
        self.assertEqual(system.service_events(trace([1, 2, 5]), watch, False), ['wait', 'provider', 'signature'])
        success = trace([1, 2, 3, 4, 5])
        self.assertEqual(system.service_events(success, watch, True), list(watch.values()))
        for bad in (trace([1, 2, 5]), trace([1, 3, 2, 4, 5]), success.replace('ffffffffffffffff', '0'*16),
                    success.replace('X00=0000000000000001', 'X00=0000000000000000')):
            with self.assertRaises(ValueError):
                system.service_events(bad, watch, True)

    def test_registration_requires_kat(self):
        cpu = Mock()
        sym = dict.fromkeys(['_q8b_aes_state', '_native_aes_kat_status', '_native_aes_registered',
                             '_native_aes_local_hw_key_uses'], 1)
        def status(values, instances=1):
            cpu.memory.side_effect = [struct.pack('<i', x) for x in values]
            return system.provider_status(cpu, sym, dict(provider='software', aes_instances={'at_getpid': instances}))
        self.assertEqual(status([6, 1, 1, 0])['registered'], 1)
        for values in ([6, 1, 1, 1], [6, 2, 1, 0], [-9, 2, 0, 0]):
            with self.assertRaises(ValueError):
                status(values)
        with self.assertRaises(ValueError):
            status([6, 1, 1, 0], 0)
