"""Synthetic controls for offline ticket evidence. No Apple inputs required."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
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
