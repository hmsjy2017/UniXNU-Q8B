import struct
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from fixture import fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import report
import stage


class Staging(unittest.TestCase):
    def test_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            test = temp/'EFI/UniXNU'
            (test/'Payloads').mkdir(parents=True)
            (test/'unixnu.toml').write_bytes((report.ROOT/'Q8bPkg/unixnu.toml').read_bytes())
            mach = temp/'input'
            mach.write_bytes(struct.pack('<8I', 0xfeedfacf, 0x100000c, 2, 2, 0, 0, 0, 0))
            dst = temp/'dev'
            args = temp, dst, mach, None, report.parse(fixture()), '1', False, False
            stage.stage(*args)
            entry = dst/'EFI/UniXNU'
            cfg = tomllib.loads((entry/'unixnu.toml').read_text())
            self.assertEqual(cfg['boot']['default'], 'probe')
            self.assertTrue(cfg['entry'][-1]['confirm'])
            self.assertTrue((entry/'Payloads/kernel.macho.adt').exists())
            self.assertEqual((entry/'Payloads/kernel.macho').read_bytes(), mach.read_bytes())
            with self.assertRaises(ValueError):
                stage.stage(*args)
            mach.write_bytes(bytes(32))
            with self.assertRaisesRegex(ValueError, 'ARM64e'):
                stage.stage(*args)
