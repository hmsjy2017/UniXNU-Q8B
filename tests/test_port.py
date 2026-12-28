import struct
import sys
import tempfile
import unittest
from pathlib import Path
from fixture import fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import report


def decode(blob):
    pos = 0
    def read(fmt):
        nonlocal pos
        result = struct.unpack_from(fmt, blob, pos)
        pos += struct.calcsize(fmt)
        return result

    def node():
        props, children = read('<II')
        values = {}
        for _ in range(props):
            key, length = read('<32sI')
            key = key.rstrip(b'\0').decode()
            if key in values:
                raise ValueError('duplicate property')
            values[key] = read(f'<{length}s{(-length)%4}x')[0]
        name = values.pop('name').rstrip(b'\0').decode()
        for _ in range(children):
            child, sub = node()
            if child in values:
                raise ValueError('duplicate node')
            values[child] = sub
        return name, values
    name, tree = node()
    if name != 'device-tree' or pos != len(blob):
        raise ValueError('bad ADT')
    return tree


class Port(unittest.TestCase):
    def test_adt(self):
        for smp in (False, True):
            with self.subTest(smp=smp), tempfile.TemporaryDirectory() as out:
                report.generate(report.parse(fixture()), Path(out), smp, '1', trust=smp)
                tree = decode((Path(out)/'kernel.macho.adt').read_bytes())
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
