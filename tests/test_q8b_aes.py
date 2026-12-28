"""Host controls for the isolated SoftwareAES build. No prelinked kernel required."""
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import q8b_aes as aes
from q8b_aes_link import adapters


def example():
    # Synthetic MH_OBJECT. Four slots stand in for a full IOService subclass.
    names = [b'__ZTV9NativeAES', b'__ZN9NativeAES5startEP9IOService', b'__ZN9NativeAES14isKeySupportedEj',
             b'__ZN9NativeAES10performAESa', b'__ZN9NativeAES10performAESb']
    data = bytearray(640)
    struct.pack_into('<6I', data, 0, 0xfeedfacf, 0x100000c, 0x80000002, 1, 3, 200)
    struct.pack_into('<II56xI', data, 32, 0x19, 152, 1)
    struct.pack_into('<QQI4xII', data, 136, 0, 48, 232, 280, 4)
    struct.pack_into('<6I', data, 184, 2, 24, 312, 5, 392, 248)
    struct.pack_into('<4I', data, 208, 0x32, 24, 2, 27 << 16)
    cursor = 1
    for i, name in enumerate(names):
        data[392+cursor:392+cursor+len(name)] = name
        struct.pack_into('<IBB', data, 312+i*16, cursor, 15, 1)
        cursor += len(name)+1
    for i in range(4):
        struct.pack_into('<Q', data, 248+8*i, (0x80010000+i) << 32)
        struct.pack_into('<II', data, 280+8*i, 16+8*i, 0xbe000001+i)
    return data


class Provider(unittest.TestCase):
    def test_adapters(self):
        methods, absolute = adapters().values()
        self.assertEqual(methods.count('bti c'), 10)
        self.assertNotIn(aes.META+':', methods)
        for name, target in aes.bindings().items():
            symbol = name if name == aes.META else name+'.original'
            self.assertIn(f'.set {symbol}, {target:#x}', absolute)
            if name != aes.META:
                self.assertIn(f'b {symbol}', methods)
        self.assertEqual(len(absolute), 22)

    def test_negative_kat_requires_pinned_source(self):
        with self.assertRaisesRegex(ValueError, 'wrong KAT input'):
            aes.negative_source(b'0x76,0x49,0xab,0xac')

    def test_object(self):
        diversity = hashlib.sha256(struct.pack('<4H', 0, 1, 2, 3)).hexdigest()
        with patch.object(aes, 'SLOTS', 4), patch.object(aes, 'DIVERSITY', diversity):
            aes.check_object(example())
            for offset in (8, 12, 160, 220, 248+4, 248+6, 280, 287, 292):
                data = example()
                data[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    aes.check_object(data)
            with self.assertRaisesRegex(ValueError, 'missing provider override'):
                aes.check_object(example().replace(b'14isKeySupported', b'14isKeySupporteX'))

    def test_command(self):
        args = ['clang', '-c', 'IOPlatformExpert.cpp', '-o', 'base.o', '-MF', 'base.d', '-MJ', 'base.json',
                '-Xclang', '-Wold', '-Xclang', '-target-feature', '-target', 'arm64e-apple-ios27.0']
        recipe = dict(file='IOPlatformExpert.cpp', arguments=args)
        cmd = aes.compile_command(recipe, Path('tree'), Path('private'))
        self.assertEqual(cmd[2], str(Path('private/NativeAES.cpp')))
        self.assertEqual(cmd[cmd.index('-o')+1], str(Path('private/NativeAES.o')))
        self.assertIn('-DNATIVE_AES_DARWIN26=1', cmd)
        self.assertIn('-target-feature', cmd)
        self.assertNotIn('-Wold', cmd)
        self.assertFalse(any(arg.startswith('base.') for arg in cmd))
        with self.assertRaises(ValueError):
            aes.compile_command(dict(file='missing', arguments=args), Path('tree'), Path('private'))

    def test_unpaired_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source/'NativeAES.cpp').write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, aes.REV):
                aes.prepare(source, source/'copy')
            self.assertFalse((source/'copy').exists())
