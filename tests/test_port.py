import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID
from fixture import fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import report
from report import decode
import md0_identity as md0


class Port(unittest.TestCase):
    def test_volume_superblocks(self):
        def block(xid, uid=None):
            sb = bytearray(4096)
            struct.pack_into('<QQII', sb, 8, 1026, xid, 13, 0)
            if uid is None:
                struct.pack_into('<4sIQ', sb, 32, b'NXSB', 4096, 3)
            else:
                sb[32:36] = b'APSB'
                sb[240:256] = UUID(int=uid).bytes
                sb[704:715] = b'Q8BRestore\0'
            sb[:8] = md0.checksum(sb)
            return sb

        nx, latest, old = block(5), block(5, 1), block(4, 1)
        disk = nx + latest + old
        self.assertEqual(md0.single_volume(disk), str(UUID(int=1)))
        with self.assertRaisesRegex(ValueError, 'unexpected md0'):
            md0.disk_uuid(disk)
        for invalid in (disk[:-1], nx+latest+block(4, 2), nx+old+old, nx+block(5, 0)+old,
                        nx+latest+old[:-1]+b'x', bytes(4096)+latest+old):
            with self.assertRaises(ValueError):
                md0.single_volume(invalid)

    def test_volume_binding(self):
        with tempfile.TemporaryDirectory() as out:
            report.generate(report.parse(fixture()), Path(out), False, '1', trust=True)
            tree = (Path(out)/'kernel.macho.adt').read_bytes()
        uid = str(UUID(int=123)).upper()
        with patch.object(md0, 'disk_uuid', return_value=uid):
            self.assertFalse(md0.audit(tree, b'', {})['md0_uuid_matches'])
            bound, volume = md0.bind(tree, b'')
            self.assertEqual(volume, uid)
            self.assertTrue(md0.audit(bound, b'', dict(md0_volume_uuid=uid))['md0_uuid_matches'])
            self.assertEqual(bound.replace(uid.encode(), md0.PROFILE_UUID.encode()), tree)
            with self.assertRaisesRegex(ValueError, 'metadata'):
                md0.audit(bound, b'', {})
            for invalid in [bound, tree.replace(md0.PROFILE_UUID.encode(), uid.encode(), 1),
                            tree.replace(b'manifest-properties', b'boot-manifest-hash\0')]:
                with self.assertRaises(ValueError):
                    md0.bind(invalid, b'')

    def test_reject_experimental_handoff_in_diagnostics(self):
        with tempfile.TemporaryDirectory() as out:
            report.generate(report.parse(fixture()), Path(out), False, '1', trust=True)
            tree = (Path(out)/'kernel.macho.adt').read_bytes()
        proxy = decode(tree)['chosen']['nvram-proxy-data']
        field = struct.pack('<32sI', b'nvram-proxy-data', len(proxy))
        self.assertEqual(tree.count(field+proxy), 1)
        with self.assertRaisesRegex(ValueError, 'property name'):
            decode(tree.replace(field, struct.pack('<32sI', b'boot-manifest-hash\0extra', len(proxy))))
        for archived in (True, False):
            for name in (b'boot-manifest-hash', b'owner-boot-manifest-domain'):
                other = tree.replace(field, struct.pack('<32sI', name, len(proxy)))
                self.assertIn(name.decode(), decode(other)['chosen'])
                with self.assertRaisesRegex(ValueError, 'manifest'):
                    report.root_policy(other, archived=archived)
            changed = tree.replace(field+proxy, field+proxy[:-1]+bytes([proxy[-1]^1]))
            with self.assertRaisesRegex(ValueError, 'NVRAM'):
                report.root_policy(changed, archived=archived)

    def test_adt(self):
        for smp in (False, True):
            with self.subTest(smp=smp), tempfile.TemporaryDirectory() as out:
                report.generate(report.parse(fixture()), Path(out), smp, '1', trust=smp)
                blob = (Path(out)/'kernel.macho.adt').read_bytes()
                tree = decode(blob)
                self.assertEqual(tree['chosen']['asmb']['lp-sip0'], bytes(8))
                self.assertEqual(tree['chosen']['asmb']['lp-sip1'], bytes(4))
                self.assertEqual(report.root_policy(blob, archived=True), blob)
                field = struct.pack('<32sI', b'lp-sip1', 4)
                for flag in (1, 2):
                    other = blob.replace(field+bytes(4), field+struct.pack('<I', flag))
                    with self.assertRaisesRegex(ValueError, 'lp-sip1'):
                        report.root_policy(other)
                    if flag == 1:
                        self.assertEqual(report.root_policy(other, archived=True), blob)
                    else:
                        with self.assertRaisesRegex(ValueError, 'lp-sip1'):
                            report.root_policy(other, archived=True)
                self.assertIn(b'radxa,dragon-q8b\0', tree['compatible'])
                self.assertEqual(tree['model'], b'Mac17,11\0')
                self.assertEqual('TrustCache' in tree['chosen']['memory-map'], smp)
                self.assertEqual(len(tree['chosen']['random-seed']), 256)
                self.assertEqual(tree['chosen']['chip-id'], struct.pack('<I', 0x6050))
                self.assertEqual(tree['chosen']['kernel-ctrr-to-be-enabled'], struct.pack('<I', 0))
                self.assertEqual(tree['chosen']['darwinboot-memory-size'], struct.pack('<Q', 1 << 30))
                self.assertEqual(len(tree['cpus']), 8 if smp else 1)
                if smp:
                    self.assertEqual(tree['psci']['method'], b'smc\0')
                for i, cpu in enumerate(tree['cpus'].values()):
                    self.assertEqual(cpu['reg'], struct.pack('<I', i*256))
                    self.assertEqual(cpu['cluster-type'], struct.pack('<I', ord('E' if i < 4 else 'P')))
                    self.assertEqual(cpu['timebase-frequency'], struct.pack('<I', 19200000))
                bus = tree['arm-io']
                self.assertEqual(bus['intc']['AAPL,phandle'], bus['timer']['interrupt-parent'])
                self.assertEqual(bus['intc']['phandle'], bus['intc']['AAPL,phandle'])
                zero, base, _ = struct.unpack('<3Q', bus['ranges'])
                d, ds, r, rs = struct.unpack('<4Q', bus['intc']['reg'])
                self.assertEqual((zero, d+base, ds, r+base, rs), (0, 0x17a00000, 65536, 0x17a60000, 1<<20))
                self.assertEqual(bus['intc']['redistributor-stride'], struct.pack('<Q', 0x20000))
                self.assertEqual(bus['timer']['interrupts'][24:36], struct.pack('<III', 1, 11, 8))

    def test_registers(self):
        self.assertEqual(report.features(0x1000010, 0, 0x100000), (True, True, True))
        self.assertEqual(report.features(0, 0x1100, 0x200000), (True, True, True))
        self.assertEqual(report.features(0, 0, 0), (False, False, False))
        self.assertEqual(report.features(0x100, 0, 0xf00000), (True, False, False))

    def test_bad_map(self):
        for text in [fixture()[:-6], fixture().replace('end 2', 'end 3'),
                     fixture().replace('90000000', '80001000'), fixture().replace('60000', '0')]:
            with self.assertRaises(ValueError):
                report.parse(text)

    def test_reject(self):
        for key, change in [('loader 1', 'loader 0'), ('board 1', 'board 0'),
                            ('mem 7', 'mem 0'), ('60000 8', '60000 8000000000000008'),
                            ('60000 8', '30000 8'), ('1000010', '0'), ('19200000 1', '19200000 2'),
                            ('mp 8 8', 'gop 800 600 800 0 12340000 200000')]:
            with self.subTest(change=change):
                r = report.parse(fixture().replace(key, change))
                self.assertTrue(report.inspect(r, assume_board=True)[0])

    def test_partial_mp(self):
        r = report.parse(fixture())
        r['cpu'] = r['cpu'][:1]
        self.assertFalse(report.inspect(r)[0])
        self.assertTrue(report.inspect(r, smp=True)[0])


if __name__ == '__main__':
    unittest.main()
