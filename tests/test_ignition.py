"""Offline controls for the beta.5 ignition trace. No guest material required."""
import struct
import unittest
from unittest.mock import Mock

import qemu_ignition as boot
from devlog import analyze, compare


class Ignition(unittest.TestCase):
    def test_live_classes(self):
        symbols = {boot.SERVICE: 100, boot.CRYPTO: 200, boot.AES: 300}
        memory = {
            108: struct.pack('<QQQII', 0, 0, 0, 0x88, 1),
            208: struct.pack('<QQQII', 400, 100, 0, 0x88, 0),
            308: struct.pack('<QQQII', 500, 200, 0, 0x120, 0),
            408: struct.pack('<Q', 600), 508: struct.pack('<Q', 600),
        }
        cpu = Mock()
        cpu.memory.side_effect = lambda addr, size: memory[addr][:size]
        self.assertEqual(boot.live_family(cpu, symbols), 0)
        for addr, offset in [(108, 28), (208, 24), (308, 8), (308, 24), (508, 0)]:
            original = memory[addr]
            memory[addr] = original[:offset] + bytes(len(original)-offset)
            with self.subTest(addr=addr, offset=offset), self.assertRaises(ValueError):
                boot.live_family(cpu, symbols)
            memory[addr] = original
        memory[308] = struct.pack('<QQQII', 500, 200, 0, 0x120, 1)
        self.assertEqual(boot.live_family(cpu, symbols), 1)
        memory[508] = struct.pack('<Q', 608)
        with self.assertRaises(ValueError):
            boot.live_family(cpu, symbols)

    def test_state_and_errno(self):
        for flags, kind in [(0, 'result'), (boot.CARRY, 'errno')]:
            data = struct.pack('<II', 21, 0) + boot.REGS.pack(45, *([0]*31), 0x4000, flags)
            regs = boot.saved_state(data)
            self.assertEqual(boot.result(regs, 0x4000), (kind, 45))
            with self.assertRaises(ValueError):
                boot.result(regs, 0x4004)
        for flavor, pc, flags in [(20, 4, 0), (21, 4, 5), (21, 0, 0), (21, 6, 0), (21, 1 << 48, 0)]:
            data = struct.pack('<II', flavor, 0) + boot.REGS.pack(*([0]*32), pc, flags)
            with self.subTest(pc=pc, flags=flags), self.assertRaises(ValueError):
                boot.saved_state(data)

    def test_service_correlation(self):
        symbols = {boot.MATCH: 4, boot.WAIT: 8, '_mdevstrategy': 12, '_process_signature': 16}
        kc = Mock()
        kc.read.return_value = b'IOAESAccelerator\0'
        events = [(4, 32, 0, 100), (100, 64, 0, 0), (8, 64, (1 << 64)-1, 112),
                  (12, 123, 0, 0), (16, 77, 0, 0)]

        def check(rows):
            log = ''.join(f' PC={pc:016x} X00={x:016x} X01={y:016x} X30={lr:016x}\n'
                          for pc, x, y, lr in rows)
            return boot.service_wait(log, symbols, kc, lambda pc: 100 <= pc < 120, 77, {100})

        self.assertEqual(check(events), 123)
        kc.read.assert_called_once_with(32, 17)
        for index, row in [(0, (4, 32, 0, 88)), (1, (100, 0, 0, 0)), (2, (8, 65, (1 << 64)-1, 112)),
                           (2, (8, 64, 0, 112)), (2, (8, 64, (1 << 64)-1, 124)), (4, (16, 78, 0, 0))]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                check(events[:index] + [row] + events[index+1:])
        for rows in [events[:3]+events[4:], events[:-1], events+[(112, 1, 0, 0)], events[3:]+events[:3]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check(rows)
        kc.read.return_value = b'other'
        with self.assertRaises(ValueError):
            check(events)

    def test_log(self):
        log = """Image4 service=IOAESAccelerator timeout=UINT64_MAX
_mdevstrategy x0=0x123
EL0 pc=0x4000
syscall 38 errno=45
syscall 294 errno=12
syscall 20 result=1
syscall 5 path=/dev/null result=0
syscall 5 path=/dev/console result=3
syscall 4 fd=3 bytes=32 result=32
syscall 4 fd=3 bytes=32 result=32
sysctl read=security.mac.img4.ignition_blob
Image4 ignition=gate_wait
Image4 IOAESAccelerator instances=0
PASS  expected wait
"""
        report = analyze(log)
        facts = report['observations']
        self.assertEqual(report['milestones'], ['md0_io', 'el0', 'pid1', 'ignition_read'])
        self.assertEqual(report['first_nonzero'], dict(event='syscall 38', line=4, code=45))
        self.assertEqual(facts['syscall_errors'], [[38, 45], [294, 12]])
        self.assertEqual(facts['pid'], 1)
        self.assertEqual(facts['opens'], [dict(path='/dev/null', result=0), dict(path='/dev/console', result=3)])
        self.assertEqual(facts['console_bytes'], 64)
        self.assertTrue(facts['image4_gate_wait'])
        self.assertEqual(facts['aes_instances'], 0)
        self.assertEqual(facts['service_wait'], 'IOAESAccelerator')
        self.assertEqual(facts['sysctl_read'], boot.OID.decode())
        shorter = analyze(log.replace('bytes=32 result=32', 'bytes=32 result=16', 1))
        self.assertEqual(compare(report, shorter)['changes'], {'console_bytes': {'before': 64, 'after': 32}})
        with self.assertRaises(ValueError):
            analyze(log + 'syscall 20 result=1')
