"""The UEFI inventory must never claim a boot authorization."""
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import firmware_probe as probe

REPORT = """Q8B | Firmware trust probe v1 | read only

FirmwareRevision = 0x60260825
SecureBoot = 1
SetupMode = 0
AuditMode = missing
DeployedMode = unknown

UEFI protocols before ExitBootServices
SCM = present
QSEECom = unknown
KMS = absent
TCG2 = absent

Image4 authorization and nonce service unverified.
Q8B PROBE END | Take a photo. Press a key to return.
"""


class FirmwareTests(unittest.TestCase):
    def test_board_transcript(self):
        path = Path(__file__).resolve().parents[1]/'evidence/Q8B-firmware-v1.txt'
        row = probe.parse(path.read_text(encoding='ascii'))
        self.assertEqual(row, dict(FirmwareRevision='0x60260825', SecureBoot='0', SetupMode='1',
                                   AuditMode='missing', DeployedMode='missing', SCM='present',
                                   QSEECom='absent', KMS='absent', TCG2='present'))

    def test_serial(self):
        row = probe.parse('BdsDxe\r\n\x1b[2J\x1b[01;01H'+REPORT.replace('\n', '\r\n'))
        self.assertEqual(list(row.values()), ['0x60260825', '1', '0', 'missing', 'unknown',
                                              'present', 'unknown', 'absent', 'absent'])

    def test_invalid_report(self):
        for old, new in [('0x60260825', '0x00'), ('SecureBoot = 1', 'SecureBoot = 2'),
                         ('SetupMode', 'SecureBoot'), ('absent', '0'), ('QSEECom = unknown\n', ''),
                         ('SCM = present', 'SCM = present\nSCM = absent'),
                         ('unverified', 'verified'), (probe.END, ''), (probe.TITLE, probe.TITLE+' extra')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                probe.parse(REPORT.replace(old, new))
        with self.assertRaises(ValueError):
            probe.parse(REPORT*2)

    def test_pe(self):
        image = bytearray(512)
        image[:2] = b'MZ'
        struct.pack_into('<I', image, 60, 128)
        image[128:134] = b'PE\0\0\x64\xaa'
        struct.pack_into('<H', image, 148, 240)
        struct.pack_into('<H', image, 152, 0x20b)
        struct.pack_into('<H', image, 220, 10)
        probe.check_pe(image)
        for offset in (0, 61, 128, 132, 149, 152, 220, 272):
            bad = image.copy()
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                probe.check_pe(bad)
        with self.assertRaises(ValueError):
            probe.check_pe(image[:300])

    def test_firmware_template_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            bios = folder/'a,b.fd'
            src = folder/'template.fd'
            src.write_bytes(b'original')
            self.assertEqual(probe.firmware_args(folder, bios, None), ['-bios', str(bios)])
            cmd = probe.firmware_args(folder, bios, src)
            self.assertIn('readonly=on,file=', cmd[1])
            self.assertTrue(cmd[1].endswith('a,,b.fd'))
            self.assertNotIn(str(src), ' '.join(cmd))
            self.assertEqual((folder/'vars.fd').read_bytes(), b'original')
            (folder/'vars.fd').write_bytes(b'changed')
            self.assertEqual(src.read_bytes(), b'original')

    def test_package(self):
        def build(root, folder):
            app = folder/'usb'/probe.EFI
            app.parent.mkdir(parents=True)
            app.write_bytes(b'probe')
            return hashlib.sha256(b'probe').hexdigest()

        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, 'build', build), \
                patch.object(probe, 'boot', return_value=probe.parse(REPORT)) as boot:
            root = Path(tmp)
            (root/'ci').mkdir()
            (root/'ci/FirmwareProbe.txt').write_bytes(b'read only')
            result = probe.run(root, root/'run', {})
            self.assertFalse(result['hardware_verified'])
            self.assertEqual(result['image4_authorization'], 'unverified')
            self.assertEqual(result['nonce_service'], 'unverified')
            with ZipFile(root/result['archive']) as archive:
                self.assertCountEqual(archive.namelist(), [probe.EFI, 'README.txt', 'SHA256SUMS'])
                self.assertEqual(archive.read(probe.EFI), b'probe')
            boot.side_effect = ValueError('incomplete log')
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                probe.run(root, root/'failed', {})
            self.assertFalse(list((root/'failed').glob('*.zip')))
