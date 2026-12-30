"""Host tests for the Q8B boot-auth architecture comparison tool."""
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import boot_auth_compare as compare


def _node(name, props=None, children=None):
    props = props or {}
    children = children or []
    out = struct.pack('<II', len(props) + 1, len(children))
    for key, value in [('name', name.encode())] + list(props.items()):
        raw = key.encode()
        assert len(raw) <= 32
        out += struct.pack('<32sI', raw.ljust(32, b'\0'), len(value)) + value + bytes((-len(value)) % 4)
    for child in children:
        out += child
    return out


def _adt(chosen_props=None, chosen_children=None):
    return _node('device-tree', {}, [_node('chosen', chosen_props or {}, chosen_children or []),
                                      _node('cpus', {}, [])])


class BootAuthCompare(unittest.TestCase):
    def test_report_shape_and_q8b_gaps(self):
        report = compare.build_report(None, Path('/nonexistent'))
        self.assertEqual(set(report['schemes']), {'uixnu_sheng', 'macos_forsheng', 'q8b'})
        self.assertEqual(report['schemes']['q8b']['trust_source'][:5], 'APPLE')
        self.assertFalse(report['q8b_adt']['present'])
        self.assertTrue(any('no Q8B ADT' in g for g in report['gaps']))

    def test_q8b_adt_facts_and_missing_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'adt'
            path.write_bytes(_adt({'unique-chip-id': b'\1' * 8}, [_node('manifest-properties', {}, [])]))
            report = compare.build_report(path, Path('/nonexistent'))
            facts = report['q8b_adt']['properties']
            self.assertEqual(facts['boot-manifest-hash'], 'absent')
            self.assertEqual(facts['owner-boot-manifest-domain'], 'absent')
            self.assertEqual(facts['gid-aes-key'], 'absent')
            self.assertEqual(facts['entangle-nonce'], 'absent')
            self.assertEqual(facts['lp-sip1'], 'absent')
            gaps = '\n'.join(report['gaps'])
            for needle in ('gid-aes-key', 'entangle-nonce', 'boot-manifest-hash', 'VerifiedRoot'):
                self.assertIn(needle, gaps)

    def test_present_gates_are_reported_not_removed(self):
        props = {'boot-manifest-hash': bytes(range(48)), 'owner-boot-manifest-domain': b'dom\0',
                 'gid-aes-key': struct.pack('<I', 1), 'entangle-nonce': struct.pack('<I', 1),
                 }
        children = [_node('manifest-properties', {}, [])]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'adt'
            path.write_bytes(_adt(props, children))
            facts = compare.build_report(path, Path('/nonexistent'))['q8b_adt']['properties']
            self.assertEqual(facts['boot-manifest-hash'], 'present')
            self.assertEqual(facts['owner-boot-manifest-domain'], 'present')
            self.assertEqual(facts['gid-aes-key'], 'present-nonzero')
            self.assertEqual(facts['entangle-nonce'], 'present-nonzero')
            self.assertEqual(facts['manifest-properties'], 'empty')

    def test_empty_identity_properties_count_as_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'adt'
            path.write_bytes(_adt({'boot-manifest-hash': b'', 'owner-boot-manifest-domain': b''}))
            gaps = '\n'.join(compare.build_report(path, Path('/nonexistent'))['gaps'])
            self.assertIn('empty identity properties are not an authorization', gaps)

    def test_reference_markers_absent_and_missing_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = compare.check_reference_markers(Path(tmp))
            self.assertFalse(result['ok'])
            self.assertTrue(any('reference checkout absent' in m for m in result['missing']))
            self.assertEqual(result['checked'], [])

    def test_cli_text_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'adt'
            path.write_bytes(_adt({}))
            first = json.dumps(compare.build_report(path, Path('/nonexistent')), sort_keys=True)
            second = json.dumps(compare.build_report(path, Path('/nonexistent')), sort_keys=True)
            self.assertEqual(first, second)
            self.assertIn('uixnu_sheng', first)
            saved = sys.argv
            try:
                sys.argv = ['boot_auth_compare.py', '--adt', str(path), '--json']
                stream = io.StringIO()
                with redirect_stdout(stream):
                    rc = compare.main()
                self.assertEqual(rc, 0)
                data = json.loads(stream.getvalue())
                self.assertEqual(data['schema'], 1)
                self.assertIn('gaps', data)
                sys.argv = ['boot_auth_compare.py', '--adt', str(path)]
                stream = io.StringIO()
                with redirect_stdout(stream):
                    self.assertEqual(compare.main(), 0)
                self.assertIn('Gaps against sheng', stream.getvalue())
            finally:
                sys.argv = saved


if __name__ == '__main__':
    unittest.main()
