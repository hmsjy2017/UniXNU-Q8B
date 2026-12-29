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
    def test_native_digest_padding(self):
        def section(owner, name, off, start, size, prot):
            return (struct.pack('<II16s4Q4I', 0x19, 152, owner, kc.BASE+off, 0x8000,
                                off, 0x8000, prot, prot, 1, 0) +
                    struct.pack('<16s16sQQI', name, owner, kc.BASE+start, size, start) + bytes(28))

        raw = bytearray(fixture(False))
        text = section(b'__TEXT', b'__const', 0, 0x1000, 0x6000, 5)
        link = section(b'__LINKINFO', b'__symbolsets', 0x8000, 0x8000, 31, 1)
        tail = raw[104:104+288+32]
        head = header(2, [text, link, tail[:288], tail[288:304], tail[304:]])
        raw[:len(head)] = head
        result = kc.reserve_native_digest(bytes(raw))
        self.assertEqual(len(result), len(raw))
        self.assertEqual(result[len(head)+80:], raw[len(head)+80:])
        self.assertEqual(result[32:184], text)
        self.assertEqual(result[184+72:336], link[72:])
        self.assertEqual(result[416:len(head)+80], tail)
        self.assertEqual(struct.unpack_from('<16s16sQQII', result, 336),
                         (b'__fips_hmacs'.ljust(16,b'\0'), b'__LINKINFO'.ljust(16,b'\0'),
                          kc.BASE+0x8020, 32, 0x8020, 5))
        with self.assertRaises(ValueError):
            kc.reserve_native_digest(result)
        for pos, value in [(len(head), 1), (0x8020, 1), (184+60, 3), (184+72+40, 0x8000),
                           (32+72+32, kc.BASE+len(head)), (184+72, b'__fips_hmacs'.ljust(16,b'\0'))]:
            bad = bytearray(raw)
            if isinstance(value, bytes):
                bad[pos:pos+len(value)] = value
            else:
                struct.pack_into('<Q' if value > 0xffffffff else '<I', bad, pos, value)
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                kc.reserve_native_digest(bad)
        signed = header(2, [text, link, tail[:288], tail[288:304], tail[304:], struct.pack('<4I', 0x1d, 16, 0, 0)])
        raw[:len(signed)] = signed
        with self.assertRaisesRegex(ValueError, 'signed'):
            kc.reserve_native_digest(raw)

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
            with self.assertRaisesRegex(ValueError, 'wrong provider'):
                prelink.read_input(path, 'a'*40, 'software')
            from q8b_aes import BAD_KAT
            record['provider'] = dict(variant='bad-kat', source_sha256=BAD_KAT)
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('input.json', json.dumps(record))
                z.writestr('native.noctf', data)
            self.assertEqual(prelink.read_input(path, 'a'*40, 'bad-kat'), data)
            for variant in (None, 'software'):
                with self.assertRaises(ValueError):
                    prelink.read_input(path, 'a'*40, variant)
            # Complete upstream provider inputs stay readable from a recorded
            # native build revision after HEAD advances with later commits.
            from q8b_aes import PREPARED
            for variant, digest in (('software', PREPARED), ('bad-kat', BAD_KAT)):
                fresh = dict(record, revision=next(iter(prelink.KNOWN_PROVIDER_REVISIONS)),
                             provider=dict(variant=variant, source_sha256=digest))
                with zipfile.ZipFile(path, 'w') as z:
                    z.writestr('input.json', json.dumps(fresh))
                    z.writestr('native.noctf', data)
                self.assertEqual(prelink.read_input(path, 'b'*40, variant), data)
            # The historical #8 prepared digests are accepted only with the
            # historical provider build revision, never with a current HEAD.
            legacy = dict(record, revision=prelink.PROVIDER_BUILD,
                          provider=dict(variant='software',
                                        source_sha256=prelink.LEGACY_PROVIDER_SOURCES['software']))
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('input.json', json.dumps(legacy))
                z.writestr('native.noctf', data)
            self.assertEqual(prelink.read_input(path, prelink.PROVIDER_BUILD, 'software'), data)
            with self.assertRaises(ValueError):
                prelink.read_input(path, prelink.PROVIDER_BUILD, 'bad-kat')
            legacy['revision'] = 'a'*40
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('input.json', json.dumps(legacy))
                z.writestr('native.noctf', data)
            with self.assertRaises(ValueError):
                prelink.read_input(path, 'a'*40, 'software')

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
