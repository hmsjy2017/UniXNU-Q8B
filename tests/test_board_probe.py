"""Board diagnostic guardrails without device payloads."""
import argparse
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import dev
from apfs_probe import IMAGE4, IMAGE4_DISK, IMAGE4_KERNEL, check_board_input, stage
from image4_probe import archive
from prelink import PROVIDER_ARCHIVES, PROVIDER_BUILD


class BoardProbeTests(unittest.TestCase):
    def test_only_positive_pinned_pair(self):
        meta = dict(provider='software', image4_service=True, revision=PROVIDER_BUILD, page_size=16384,
                    input_zip_sha256=PROVIDER_ARCHIVES['software'], sha256=IMAGE4_KERNEL)
        check_board_input(meta, IMAGE4_KERNEL, IMAGE4_DISK)
        for change in [dict(provider='bad-kat'), dict(image4_service=False), dict(page_size=4096),
                       dict(input_zip_sha256=PROVIDER_ARCHIVES['bad-kat']), dict(revision='old'),
                       dict(sha256='other')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_board_input(meta | change, IMAGE4_KERNEL, IMAGE4_DISK)
        with self.assertRaises(ValueError):
            check_board_input(meta, 'other', IMAGE4_DISK)
        with self.assertRaises(ValueError):
            check_board_input(meta, IMAGE4_KERNEL, 'other')
        with self.assertRaisesRegex(ValueError, 'static cache'):
            stage(None, None, None, IMAGE4)

    def test_archive_checks_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            usb = folder/'usb'
            usb.mkdir()
            (usb/'payload').write_bytes(b'original')
            (usb/'SHA256SUMS').write_text(hashlib.sha256(b'original').hexdigest()+'  payload\n')
            dest = folder/'ok.zip'
            self.assertEqual(archive(usb, dest), hashlib.sha256(dest.read_bytes()).hexdigest())
            (usb/'unexpected').touch()
            with self.assertRaisesRegex(ValueError, 'contents'):
                archive(usb, folder/'extra.zip')
            (usb/'unexpected').unlink()
            (usb/'payload').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                archive(usb, folder/'changed.zip')

    def test_failed_qemu_or_nonzero_csr_never_publishes(self):
        args = argparse.Namespace(candidate=Path('unused'), kit=None)
        for code, logline in [(1, 'Image4 csr_config=0'), (0, 'Image4 csr_config=2048'), (0, '')]:
            def run(cmd, log, env):
                if '--board' in cmd:
                    log.write_text(logline)
                    return code
                Path(cmd[-1]).mkdir()
                return 0

            with tempfile.TemporaryDirectory() as tmp, patch.object(dev, 'RUNS', Path(tmp)), \
                    patch.object(dev, 'find_kit', return_value=Path(tmp)), patch.object(dev, 'git_state'), \
                    patch.object(dev, 'execute', side_effect=run), patch('image4_probe.archive') as zip_usb:
                with self.assertRaises(ValueError):
                    dev.board_probe(args, {})
                zip_usb.assert_not_called()
                self.assertFalse(list(Path(tmp).rglob('usb')))
