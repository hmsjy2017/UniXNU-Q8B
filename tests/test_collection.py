import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import collection as kc
import prelink


def segment(va, offset, size, prot):
    return struct.pack('<II16s4Q4I', 0x19, 72, b'__TEXT', va, size, offset, size, prot, prot, 0, 0)


def member(name, offset):
    label = name.encode() + b'\0'
    length = (32 + len(label) + 7) & ~7
    return struct.pack('<IIQQII', kc.MEMBER, length, kc.BASE + offset, offset, 32, 0) + label.ljust(length-32, b'\0')


def header(kind, commands, flags=0):
    body = b''.join(commands)
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, 2, kind, len(commands), len(body), flags, 0) + body


def fixture(fileset=True):
    raw = bytearray(65536)
    pc = kc.BASE + 0x4800
    thread = struct.pack('<4I', 5, 288, 6, 68) + bytes(256) + struct.pack('<QQ', pc, 0)
    parent = [segment(kc.BASE, 0, len(raw), 5), thread, struct.pack('<4I', kc.CHAINED, 16, 0xc000, 256)]
    if fileset:
        child = header(2, [segment(kc.BASE+0x4000, 0x4000, 0x4000, 5), thread], 0x80000000)
        raw[0x4000:0x4000+len(child)] = child
        parent += [member(kc.KERNEL, 0x4000), member(kc.AMFI, 0x8000)]
    else:
        parent.append(struct.pack('<4I', kc.SPLIT, 16, 0xd000, 128))
        raw[0xd000] = 0x7f
        raw[0x5000:0x5000+len(b'_unixnu_kernel_stack_shift\0')] = b'_unixnu_kernel_stack_shift\0'
    image = header(12 if fileset else 2, parent)
    raw[:len(image)] = image
    return bytes(raw)


class Collection(unittest.TestCase):
    def test_loader(self):
        image = fixture()
        self.assertEqual(kc.check_collection(image, {kc.AMFI})['entry'], hex(kc.BASE+0x4800))
        with self.assertRaises(ValueError):
            kc.check_collection(image, kc.ROOTS)
        for offset, fmt, value in [(12, 'I', 2), (32+72+288, 'I', 0),
                                   (32+72+288+16+16, 'Q', 0x5000),
                                   (0x4000+24, 'I', 0), (0x4000+32+60, 'I', 7),
                                   (0x4000+32+40, 'Q', 0x4008), (0x4000+32+72+272, 'Q', kc.BASE+0x4804)]:
            bad = bytearray(image)
            struct.pack_into('<'+fmt, bad, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                kc.check_collection(bad, {kc.AMFI})

    def test_input_archive(self):
        data = fixture(False)
        with self.assertRaises(ValueError):
            kc.check_input(fixture())
        with self.assertRaises(ValueError):
            kc.check_input(data.replace(b'_unixnu_kernel_stack_shift', b'_'*26))
        with self.assertRaises(ValueError):
            kc.check_collection(data, set())
        record = dict(mode='prelink-input', profile=prelink.PROFILE, kernelcache_sha256=prelink.CACHE_SHA,
                      revision='a'*40, sha256=hashlib.sha256(data).hexdigest())
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/'input.zip'
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('input.json', json.dumps(record))
                z.writestr('native.noctf', data)
            self.assertEqual(prelink.read_input(path, 'a'*40), data)
            with self.assertRaises(ValueError):
                prelink.read_input(path, 'b'*40)

    def test_prelink_record(self):
        raw = fixture()
        record = dict(format='MH_FILESET', inputs=dict(entry=kc.KERNEL, native_sha256='a', kernelcache_sha256='b'),
                      closure=sorted(kc.ROOTS), early_security_init={kc.AMFI: prelink.INIT}, page_size=16384,
                      mapping_complete=True, candidate_written=True, allow_missing=False, stub_symbol=None,
                      stubbed={}, missing={}, candidate_bytes=len(raw), candidate_sha256=hashlib.sha256(raw).hexdigest())
        args = (raw, 'a', 'b', kc.ROOTS, prelink.INIT)
        kc.check_record(record, *args)
        for key, value in dict(missing={'x': 1}, allow_missing=True, stubbed={'x': 1}, early_security_init={},
                               mapping_complete=False, page_size=4096, closure=[], candidate_sha256='wrong').items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                kc.check_record({**record, key: value}, *args)
