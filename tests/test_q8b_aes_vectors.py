"""Compare pinned upstream modes with the prepared Q8B driver on public vectors.

Run via unittest with Q8B_AES_SOURCE pointing at SoftwareAES and cryptography
on PYTHONPATH. Needs clang++, g++ or zig. The host supplies the CBC primitive
and memory descriptors, so these are not kernel or corecrypto integration tests.
"""
import ctypes as ct
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import q8b_aes as aes

SOURCE = Path(os.environ.get('Q8B_AES_SOURCE', aes.UP/'drivers/SoftwareAES'))
if not SOURCE.exists() and 'Q8B_AES_SOURCE' not in os.environ:
    SOURCE = aes.ROOT/'out/v09/beta5/SoftwareAES'
requires_source = unittest.skipUnless(SOURCE.exists() or 'Q8B_AES_SOURCE' in os.environ,
                                      'pinned SoftwareAES source unavailable')


class Inputs(unittest.TestCase):
    @requires_source
    def test_isolated_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            folders = aes.prepare_variants(SOURCE, Path(tmp))
            for variant, digest in [('software', aes.PREPARED), ('bad-kat', aes.BAD_KAT)]:
                folder = folders[variant]
                self.assertEqual(folder, Path(tmp)/variant)
                self.assertEqual(aes.sha(folder/'NativeAES.cpp'), digest)
                self.assertEqual(aes.sha(folder/'OriginalAESABI.h'), aes.HEADER)


def compiler():
    for name in ('clang++', 'g++'):
        if shutil.which(name):
            return [name]
    if shutil.which('zig'):
        return ['zig', 'cc']
    raise unittest.SkipTest('host C++ compiler unavailable')


# No kernel headers or platform identity hooks. The CBC callback supplies the
# same no-padding, block-count interface for both copies of the upstream code.
SHIM = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif
using IOReturn = uint32_t;
constexpr IOReturn kIOReturnSuccess = 0, kIOReturnBadArgument = 0xe00002c2, kIOReturnUnsupported = 0xe00002c7,
    kIOReturnNoMemory = 0xe00002bd, kIOReturnIOError = 0xe00002ca;
using task_t = int;
using mach_vm_address_t = uintptr_t;
enum { kernel_task = 1, kIODirectionInOut, kIODirectionOut, kIODirectionIn };
static uint64_t mach_absolute_time() { return 0; }
static void cc_clear(size_t n, void *p) { memset(p, 0, n); }
#define IOMalloc malloc
#define IOFree(p, n) free(p)
static bool unbalanced;
struct IOMemoryDescriptor {
    unsigned char *data;
    size_t length;
    bool owned;
    unsigned prepared;
    static IOMemoryDescriptor *withAddressRange(uintptr_t p, size_t n, int, task_t) {
        auto *d = static_cast<IOMemoryDescriptor *>(malloc(sizeof(IOMemoryDescriptor)));
        *d = {reinterpret_cast<unsigned char *>(p), n, false, 0};
        return d;
    }
    static IOMemoryDescriptor *withCapacity(size_t n, int dir) {
        auto *d = withAddressRange(0, n, dir, kernel_task);
        d->data = static_cast<unsigned char *>(calloc(1, n));
        d->owned = true;
        return d;
    }
    void release() { if (prepared) unbalanced = true; if (owned) free(data); free(this); }
    size_t getLength() const { return length; }
    IOReturn prepare() { ++prepared; return 0; }
    void complete() { if (!prepared) unbalanced = true; else --prepared; }
    size_t readBytes(size_t pos, void *dst, size_t n) {
        if (pos > length || n > length-pos) return 0;
        memcpy(dst, data+pos, n);
        return n;
    }
    size_t writeBytes(size_t pos, const void *src, size_t n) {
        if (pos > length || n > length-pos) return 0;
        memcpy(data+pos, src, n);
        return n;
    }
};
using IOBufferMemoryDescriptor = IOMemoryDescriptor;
using Byte = unsigned char;
using Primitive = int (*)(int, const Byte *, unsigned, const Byte *, const Byte *, unsigned, Byte *);
static Primitive primitive;
struct aes_encrypt_ctx { const Byte *key; unsigned n; };
using aes_decrypt_ctx = aes_encrypt_ctx;
static int aes_encrypt_key(const Byte *p, unsigned n, aes_encrypt_ctx *ctx) {
    *ctx = {p, n};
    return 0;
}
#define aes_decrypt_key aes_encrypt_key
#define aes_encrypt_cbc(p, iv, blocks, out, ctx) primitive(0, (ctx)->key, (ctx)->n, iv, p, blocks, out)
#define aes_decrypt_cbc(p, iv, blocks, out, ctx) primitive(1, (ctx)->key, (ctx)->n, iv, p, blocks, out)
"""

ENTRY = r"""
EXPORT int selftest(Primitive fn, int negative) {
    primitive = fn;
    unbalanced = false;
    bool result;
    if (negative) {
        negative_control::NativeAES provider;
        result = negative_control::knownAnswerTest(&provider);
    } else {
        software::NativeAES provider;
        result = software::knownAnswerTest(&provider);
    }
    return unbalanced ? -1 : result;
}
EXPORT IOReturn compare(Primitive fn, int reference, unsigned op, Byte *key, unsigned n,
                        IOAESIV *iv, Byte *src, Byte *dst, size_t bytes) {
    primitive = fn;
    IOAESKeyData raw = {};
    raw.bits = n * 8;
    if (n > sizeof(raw.bytes)) return kIOReturnBadArgument;
    memcpy(raw.bytes, key, n);
    if (reference) return upstream::runAES(src, dst, bytes, iv->bytes, raw, op);
    software::NativeAES provider;
    unbalanced = false;
    auto status = provider.performAES(src, dst, kernel_task, bytes, iv,
        static_cast<IOAESOperation>(op), &raw, nullptr, nullptr);
    return unbalanced ? kIOReturnIOError : status;
}
"""


def host_source(variants):
    header = (variants['software']/'OriginalAESABI.h').read_text()
    original = SOURCE/'NativeAES.cpp'
    aes.require(aes.sha(original) == aes.SOURCE, 'wrong upstream modes')
    code = original.read_text(encoding='utf-8')
    modes = code[code.index('static int cbc('):code.index('static bool knownAnswerTest(')]
    parts = [SHIM, header[header.index('struct IOAESIV'):header.index('class IOAESAccelerator :')],
             'namespace upstream {', modes, '}']
    for variant, namespace in [('software', 'software'), ('bad-kat', 'negative_control')]:
        code = (variants[variant]/'NativeAES.cpp').read_text()
        # Use the real overloads, key query, callback checks and known-answer
        # test. Only IOKit inheritance, metadata and registration are omitted.
        declarations = code[code.index('  bool isKeySupported'):code.index('OSDefineMetaClass')]
        parts.extend(['namespace ' + namespace + ' {',
                      code[code.index('volatile uint32_t'):code.index('}\n\nclass NativeAES')],
                      'struct NativeAES {', declarations.replace(' override', ''),
                      code[code.index('static int cbc('):code.index('bool NativeAES::start(')],
                      code[code.index('static IOReturn badRequest()'):], '}'])
    return '\n'.join([*parts, ENTRY])


PTR, UINT = ct.c_void_p, ct.c_uint
CBC = ct.CFUNCTYPE(ct.c_int, ct.c_int, PTR, UINT, PTR, PTR, UINT, PTR)


@requires_source
class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ModuleNotFoundError as exc:
            raise unittest.SkipTest('cryptography required for host AES vectors') from exc

        @CBC
        def primitive(decrypt, key, n, iv, src, blocks, dst):
            try:
                cipher = Cipher(algorithms.AES(ct.string_at(key, n)), modes.CBC(ct.string_at(iv, 16)))
                context = cipher.decryptor() if decrypt else cipher.encryptor()
                output = context.update(ct.string_at(src, blocks*16)) + context.finalize()
                ct.memmove(dst, output, len(output))
                return 0
            except Exception:
                return -1  # exceptions cannot cross a ctypes callback

        cls.primitive = primitive
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        variants = aes.prepare_variants(SOURCE, root)
        cpp = root/'vectors.cpp'
        cpp.write_text(host_source(variants), encoding='utf-8')
        lib = root/('vectors.dll' if os.name == 'nt' else 'vectors.so')
        subprocess.run([*compiler(), '-std=c++17', '-shared', '-fPIC', '-fno-rtti',
                        '-fno-exceptions', str(cpp), '-o', str(lib)], cwd=root, check=True)
        cls.lib = ct.CDLL(str(lib))
        if os.name == 'nt':
            from _ctypes import FreeLibrary
            cls.addClassCleanup(FreeLibrary, cls.lib._handle)
        cls.lib.selftest.argtypes = [CBC, ct.c_int]
        cls.lib.compare.argtypes = [CBC, ct.c_int, UINT, PTR, UINT, PTR, PTR, PTR, ct.c_size_t]
        cls.lib.compare.restype = UINT

    def run_mode(self, reference, op, key, iv, data, inplace=False):
        src, state = ct.create_string_buffer(data), ct.create_string_buffer(iv)
        dst = src if inplace else ct.create_string_buffer(len(data))
        status = self.lib.compare(self.primitive, reference, op, key, len(key), state, src, dst, len(data))
        return status, dst.raw[:len(data)], state.raw[:16]

    def test_kat_controls(self):
        self.assertEqual(self.lib.selftest(self.primitive, False), 1)
        self.assertEqual(self.lib.selftest(self.primitive, True), 0)

    def test_modes(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        # SP 800-38A F.1, F.2, F.5. Extend past the driver's 4096-byte boundary.
        plain = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a') * 257
        keys = ('2b7e151628aed2a6abf7158809cf4f3c',
                '8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b',
                '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4')
        for op, first in [(0, '7649abac8119b246cee98e9b12e9197d'),
                          (2, '3ad77bb40d7a3660a89ecaf32466ef97'),
                          (4, '874d6191b620e3261bef6864990db6ce')]:
            iv = bytes(range(240, 256)) if op == 4 else bytes(range(16))
            for text in keys:
                key = bytes.fromhex(text)
                with self.subTest(op=op, bits=len(key)*8):
                    rc, cipher, end = self.run_mode(True, op, key, iv, plain)
                    self.assertEqual(rc, 0)
                    if len(key) == 16:
                        self.assertEqual(cipher[:16].hex(), first)
                    mode = {0: modes.CBC(iv), 2: modes.ECB(), 4: modes.CTR(iv)}[op]
                    enc = Cipher(algorithms.AES(key), mode).encryptor()
                    self.assertEqual(cipher, enc.update(plain) + enc.finalize())
                    expected = {0: cipher[-16:], 2: iv, 4: (int.from_bytes(iv, 'big') + 257).to_bytes(16, 'big')}
                    self.assertEqual(end, expected[op])
                    self.assertEqual(self.run_mode(False, op, key, iv, plain), (0, cipher, end))
                    for ref in (True, False):
                        self.assertEqual(self.run_mode(ref, op+1, key, iv, cipher, True), (0, plain, end))

    def test_rejections(self):
        iv = bytes(range(16))
        for op, keylen, length, error in [(0, 15, 16, 0xe00002c2), (0, 16, 15, 0xe00002c2),
                                          (6, 16, 16, 0xe00002c7)]:
            data = b'X' * length
            self.assertEqual(self.run_mode(False, op, bytes(keylen), iv, data, True), (error, data, iv))


if __name__ == '__main__':
    unittest.main()
