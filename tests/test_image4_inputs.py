"""Synthetic controls for offline ticket evidence. No Apple inputs required."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import image4_inputs as audit


class Image4Inputs(unittest.TestCase):
    def test_reject_unknown_tickets_before_der_slices(self):
        for name in audit.TICKETS:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                audit.verify_ticket(name, bytes(8204), b'')

    def test_bind_signed_field_to_component_and_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'payload'
            path.write_bytes(b'test-only')
            digest = hashlib.sha384(path.read_bytes()).digest()
            body = b'\x16\x04krnl'+bytes(13)+b'DGST\x04\x30'+digest
            audit.check_digest(body, 'krnl', 25, digest, path)
            for bad, name, offset, expected in [
                    (body, 'dtre', 25, digest), (body, 'krnl', 24, digest),
                    (body[:-1], 'krnl', 25, digest), (body, 'krnl', 25, bytes(48)),
                    (body.replace(b'DGST', b'XXXX'), 'krnl', 25, digest)]:
                with self.assertRaisesRegex(ValueError, 'DGST'):
                    audit.check_digest(bad, name, offset, expected, path)
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'original krnl'):
                audit.check_digest(body, 'krnl', 25, digest, path)

    def test_reject_unpinned_reference_tree(self):
        with self.assertRaisesRegex(ValueError, 'dtre IM4P'):
            audit.adt_comparison(bytes(106603), bytes(13604))

    def test_require_paired_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder/'kernel.macho'
            path.write_bytes(b'fixture')
            meta = dict(mode='prelinked', inputs=dict(kernelcache_sha256=audit.CACHE_SHA),
                        sha256=audit.sha(path), page_size=16384)
            for bad in [dict(page_size=4096), dict(inputs=dict(kernelcache_sha256='other')),
                        dict(sha256='other'), dict(mode='native')]:
                (folder/'build.json').write_text(json.dumps({**meta, **bad}))
                with self.assertRaisesRegex(ValueError, 'distinct Q8B'):
                    audit.candidate_digest(folder)
            (folder/'build.json').write_text(json.dumps(meta))
            self.assertEqual(audit.candidate_digest(folder), meta['sha256'])
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'distinct Q8B'):
                audit.candidate_digest(folder)

    def test_board_menu_uses_expected_files(self):
        def menu():
            data = tomllib.loads((audit.ROOT/'ci/native.toml').read_text())
            data['entry'][1].update(initrd=audit.IMAGE4.path, args=' '.join(
                audit.MD0_ARGS + audit.BOARD['payload']['kernel_args']))
            return data

        self.assertEqual(audit.board_menu(menu())['path'], 'Payloads/kernel.macho')
        for field, value in [('initrd', 'other.apfs'), ('path', 'other.kernel'),
                             ('confirm', ''), ('args', 'rd=disk0')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = menu()
                data['entry'][1][field] = value
                audit.board_menu(data)
        data = menu()
        data['boot']['default'] = 'native'
        with self.assertRaises(ValueError):
            audit.board_menu(data)

    def test_usb_never_falls_back_to_an_adjacent_kernel(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            kernel = folder/'EFI/UniXNU/Payloads/kernel.macho'
            kernel.parent.mkdir(parents=True)
            kernel.write_bytes(b'usb')
            (folder/'kernel.macho').write_bytes(b'unrelated')
            meta = dict(mode='prelinked', inputs=dict(kernelcache_sha256=audit.CACHE_SHA),
                        sha256=audit.sha(kernel), page_size=16384, package_version=audit.IMAGE4.version)
            self.assertEqual(audit.candidate_digest(folder, meta), meta['sha256'])
            kernel.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'distinct Q8B'):
                audit.candidate_digest(folder, meta)
            del meta['package_version']
            with self.assertRaisesRegex(ValueError, 'complete USB'):
                audit.candidate_digest(folder, meta)

    def test_reject_mixed_payloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            payloads = base/'Payloads'
            payloads.mkdir()
            for name in ['kernel.macho', 'kernel.macho.adt', 'kernel.macho.trustcache',
                         'Q8bProbe.efi', 'restore-md0.apfs']:
                (payloads/name).touch()
            audit.check_payload_set(base)
            for optional in ['kernel.macho.vroot', 'kernel.macho.gpuaddon']:
                with self.subTest(optional=optional):
                    (payloads/optional).touch()
                    with self.assertRaisesRegex(ValueError, 'payload set'):
                        audit.check_payload_set(base)
                    (payloads/optional).unlink()
