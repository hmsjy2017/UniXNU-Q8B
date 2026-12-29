"""Host-side verification of the restored, complete upstream SoftwareAES driver.

The real ``NativeAES.cpp``/``OriginalAESABI.h`` at the pinned revision are
compiled as one translation unit against minimal host stubs for IOKit,
corecrypto/SHA-256 and the I/O memory descriptors.  No selector, identity or
key-derivation code is cut out.  Only the three optional board/AKS weak hook
defaults are replaced by declarations whose strong definitions the harness can
drive from Python, and the unchanged normal and bad-kat sources are built as
two separate shared libraries.

Needs clang++, g++ or zig (``zig cc``).  ``Q8B_AES_SOURCE`` may point at the
pinned SoftwareAES checkout.  These are host unit tests, not kernel,
corecrypto-integration or QEMU/boot tests.
"""
import ctypes as ct
import hashlib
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

CHIP = bytes.fromhex('0011223344556677')
AKS = bytes(range(0x40, 0x60))
LABELS = {
    0: b'UniXNU software AES key 0x8a4\x00',
    1: b'UniXNU software AES key 0x899\x00',
    2: b'UniXNU software AES key 0x89c\x00',
}
LOCAL_DOMAIN = b'unixnu-xigua-local-aes-v1'

# IDs exported by the ENTRY block as host_stat().
(KAT, REGISTERED, INTERFACE, COMPLETED, UNSUPPORTED, LAST_UNSUP_SEL,
 NONCE_USES, FAIRPLAY_USES, FAIRPLAY_89C_USES, LOCAL_HW_USES,
 LAST_UNSUP_BITS, KEY_QUERIES, REFUSED_QUERIES, LAST_REFUSED_QUERY,
 BAD_REQUESTS, BYTES, TICKS) = range(17)

PTR, UINT, U64 = ct.c_void_p, ct.c_uint, ct.c_ulonglong
CBC = ct.CFUNCTYPE(ct.c_int, ct.c_int, PTR, UINT, PTR, PTR, UINT, PTR)


def device_key(kind, bits, identity):
    return hashlib.sha256(LABELS[kind] + identity).digest()[:bits // 8]


def local_key(sel, bits, identity):
    return hashlib.sha256(LOCAL_DOMAIN + identity + sel.to_bytes(4, 'little')).digest()[:bits // 8]


class Inputs(unittest.TestCase):
    @requires_source
    def test_isolated_variants(self):
        self.assertEqual(aes.sha(SOURCE/'NativeAES.cpp'), aes.SOURCE)
        self.assertEqual(aes.sha(SOURCE/'OriginalAESABI.h'), aes.HEADER)
        with tempfile.TemporaryDirectory() as tmp:
            folders = aes.prepare_variants(SOURCE, Path(tmp))
            for variant, digest in [('software', aes.PREPARED), ('bad-kat', aes.BAD_KAT)]:
                folder = folders[variant]
                self.assertEqual(folder, Path(tmp)/variant)
                self.assertEqual(aes.sha(folder/'NativeAES.cpp'), digest)
                self.assertEqual(aes.sha(folder/'OriginalAESABI.h'), aes.HEADER)
            normal = (folders['software']/'NativeAES.cpp').read_bytes()
            self.assertEqual(normal, (SOURCE/'NativeAES.cpp').read_bytes())
            for marker in (b'native_aks_state_enabled', b'native_aks_device_id',
                           b'native_aes_local_hardware_selectors', b'derivedDeviceKey',
                           b'deriveLocalHardwareKey', b'0x8a4', b'0x899', b'0x89c',
                           b'kNonceEntangleSelector = 0x8a4', b'gInKnownAnswerTest'):
                self.assertIn(marker, normal)


def compiler():
    for name in ('clang++', 'g++'):
        if shutil.which(name):
            return [name]
    if shutil.which('zig'):
        # `zig cc` does not link the C++ runtime on Windows; `zig c++` does.
        return ['zig', 'c++']
    raise unittest.SkipTest('host C++ compiler unavailable')


# ---- minimal host headers (include/IOKit/..., include/libkern/..., ...) ----

STUBS = {}

STUBS['IOKit/IOService.h'] = r"""
#pragma once
#include <stdint.h>
#include <stddef.h>
using IOReturn = uint32_t;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnBadArgument = 0xe00002c2;
constexpr IOReturn kIOReturnUnsupported = 0xe00002c7;
constexpr IOReturn kIOReturnNoMemory = 0xe00002bd;
constexpr IOReturn kIOReturnIOError = 0xe00002ca;
class IOWorkLoop;
class OSSymbol;
class OSObject { public: virtual ~OSObject() {} };
#define OSDeclareDefaultStructors(className) public: className();
#define OSDefineMetaClassAndStructors(className, superclassName) className::className() : superclassName() {}
class IOService : public OSObject {
public:
    unsigned char host_padding[0x88 - sizeof(OSObject)];
    IOService() {}
    virtual bool start(IOService *) { return true; }
    virtual IOWorkLoop *getWorkLoop() const { return nullptr; }
    virtual IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) {
        return kIOReturnSuccess;
    }
    virtual bool setProperty(const char *, bool) { return true; }
    virtual void registerService() {}
};
"""

STUBS['IOKit/IOMemoryDescriptor.h'] = r"""
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <IOKit/IOService.h>
using mach_vm_address_t = uintptr_t;
using task_t = int;
enum { kernel_task = 1 };
enum { kIODirectionInOut = 1, kIODirectionOut = 2, kIODirectionIn = 3 };
inline bool host_unbalanced = false;
struct IOMemoryDescriptor {
    unsigned char *data;
    size_t length;
    bool owned;
    unsigned prepared;
    static IOMemoryDescriptor *withAddressRange(mach_vm_address_t p, size_t n, int, task_t) {
        IOMemoryDescriptor *d = static_cast<IOMemoryDescriptor *>(malloc(sizeof(IOMemoryDescriptor)));
        if (!d) return nullptr;
        d->data = reinterpret_cast<unsigned char *>(p);
        d->length = n;
        d->owned = false;
        d->prepared = 0;
        return d;
    }
    static IOMemoryDescriptor *withCapacity(size_t n, int dir) {
        IOMemoryDescriptor *d = withAddressRange(0, n, dir, kernel_task);
        if (!d) return nullptr;
        d->data = static_cast<unsigned char *>(calloc(1, n ? n : 1));
        if (!d->data) { free(d); return nullptr; }
        d->owned = true;
        return d;
    }
    void release() {
        if (prepared) host_unbalanced = true;
        if (owned) free(data);
        free(this);
    }
    size_t getLength() const { return length; }
    IOReturn prepare() { ++prepared; return kIOReturnSuccess; }
    void complete() { if (!prepared) host_unbalanced = true; else --prepared; }
    size_t readBytes(size_t pos, void *dst, size_t n) {
        if (pos > length || n > length - pos) return 0;
        memcpy(dst, data + pos, n);
        return n;
    }
    size_t writeBytes(size_t pos, const void *src, size_t n) {
        if (pos > length || n > length - pos) return 0;
        memcpy(data + pos, src, n);
        return n;
    }
};
using IOBufferMemoryDescriptor = IOMemoryDescriptor;
"""

STUBS['IOKit/IOLib.h'] = r"""
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
inline uint64_t host_clock_tick = 0;
static inline uint64_t mach_absolute_time() { return ++host_clock_tick; }
#define IOMalloc(size) malloc(size)
#define IOFree(p, size) free(p)
"""

STUBS['IOKit/IOBufferMemoryDescriptor.h'] = r"""
#pragma once
#include <IOKit/IOMemoryDescriptor.h>
"""

STUBS['libkern/crypto/aes.h'] = r"""
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <IOKit/IOMemoryDescriptor.h>
using HostPrimitive = int (*)(int, const unsigned char *, unsigned, const unsigned char *,
                              const unsigned char *, unsigned, unsigned char *);
inline HostPrimitive host_primitive = nullptr;
struct aes_encrypt_ctx { const unsigned char *key; unsigned n; };
using aes_decrypt_ctx = aes_encrypt_ctx;
static inline int aes_encrypt_key(const unsigned char *p, unsigned n, aes_encrypt_ctx *ctx) {
    ctx->key = p;
    ctx->n = n;
    return 0;
}
#define aes_decrypt_key aes_encrypt_key
static inline int host_aes_cbc(int decrypt, const unsigned char *key, unsigned n,
                               const unsigned char *iv, const unsigned char *in,
                               unsigned blocks, unsigned char *out) {
    if (!host_primitive) return -1;
    return host_primitive(decrypt, key, n, iv, in, blocks, out);
}
#define aes_encrypt_cbc(p, iv, blocks, out, ctx) \
    host_aes_cbc(0, (ctx)->key, (ctx)->n, iv, p, blocks, out)
#define aes_decrypt_cbc(p, iv, blocks, out, ctx) \
    host_aes_cbc(1, (ctx)->key, (ctx)->n, iv, p, blocks, out)
"""

STUBS['libkern/crypto/crypto_internal.h'] = r"""
#pragma once
struct host_crypto_funcs {
    void *ccaes_cbc_encrypt;
    void *ccaes_cbc_decrypt;
};
extern host_crypto_funcs *g_crypto_funcs;
"""

STUBS['corecrypto/cc.h'] = r"""
#pragma once
#include <stddef.h>
#include <string.h>
static inline void cc_clear(size_t n, void *p) { memset(p, 0, n); }
"""

STUBS['kern/task.h'] = r"""
#pragma once
#include <IOKit/IOMemoryDescriptor.h>
"""

STUBS['libkern/crypto/sha2.h'] = r"""
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef struct SHA256_CTX {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;
} SHA256_CTX;
#define SHA256_DIGEST_LENGTH 32
static inline uint32_t host_sha_rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t host_sha_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static inline void host_sha_transform(SHA256_CTX *ctx, const uint8_t d[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)d[4*i] << 24) | ((uint32_t)d[4*i+1] << 16) |
               ((uint32_t)d[4*i+2] << 8) | d[4*i+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = host_sha_rotr(w[i-15], 7) ^ host_sha_rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = host_sha_rotr(w[i-2], 17) ^ host_sha_rotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->state[0],b=ctx->state[1],c=ctx->state[2],dd=ctx->state[3],
             e=ctx->state[4],f=ctx->state[5],g=ctx->state[6],h=ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = host_sha_rotr(e,6) ^ host_sha_rotr(e,11) ^ host_sha_rotr(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + host_sha_k[i] + w[i];
        uint32_t S0 = host_sha_rotr(a,2) ^ host_sha_rotr(a,13) ^ host_sha_rotr(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=dd+t1; dd=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=dd;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}
static inline void SHA256_Init(SHA256_CTX *ctx) {
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}
static inline void SHA256_Update(SHA256_CTX *ctx, const void *data, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = p[i];
        if (ctx->datalen == 64) { host_sha_transform(ctx, ctx->data); ctx->bitlen += 512; ctx->datalen = 0; }
    }
}
static inline void SHA256_Final(unsigned char *hash, SHA256_CTX *ctx) {
    uint32_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    if (i < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0;
        host_sha_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    for (int j = 0; j < 8; ++j) ctx->data[63-j] = (uint8_t)(ctx->bitlen >> (8*j));
    host_sha_transform(ctx, ctx->data);
    for (int j = 0; j < 4; ++j)
        for (int k = 0; k < 8; ++k)
            hash[4*k + j] = (uint8_t)((ctx->state[k] >> (24 - 8*j)) & 0xff);
}
"""

STUBS['IOKit/IODeviceTreeSupport.h'] = r"""
#pragma once
#include <IOKit/IOService.h>
#include <string.h>
struct OSData : OSObject {
    const unsigned char *bytes;
    unsigned length;
    const void *getBytesNoCopy() const { return bytes; }
    unsigned getLength() const { return length; }
};
inline const void *gIODTPlane = nullptr;
inline unsigned char host_chip_bytes[8] = {};
inline bool host_has_chip = false;
inline bool host_fairplay_flag = false;
struct IORegistryEntry {
    static IORegistryEntry *fromPath(const char *path, const void *plane);
    OSObject *getProperty(const char *name);
    void release() {}
};
inline IORegistryEntry host_chosen_entry;
inline IORegistryEntry *IORegistryEntry::fromPath(const char *path, const void *plane) {
    (void)plane;
    if (path && strcmp(path, "/chosen") == 0) return &host_chosen_entry;
    return nullptr;
}
inline OSObject *IORegistryEntry::getProperty(const char *name) {
    static OSData chip_data;
    static OSData flag_data;
    static unsigned char flag_one = 1;
    if (!name) return nullptr;
    if (strcmp(name, "unique-chip-id") == 0) {
        if (!host_has_chip) return nullptr;
        chip_data.bytes = host_chip_bytes;
        chip_data.length = 8;
        return &chip_data;
    }
    if (strcmp(name, "fairplay-local-selectors") == 0) {
        if (!host_fairplay_flag) return nullptr;
        flag_data.bytes = &flag_one;
        flag_data.length = 1;
        return &flag_data;
    }
    return nullptr;
}
#define OSDynamicCast(type, expr) static_cast<type *>(expr)
"""

# Strong hook definitions linked into each host library.  The three weak
# default definitions in the upstream source are turned into declarations in
# the harness copy so these strong definitions are used on every toolchain.
HOOKS = r"""
#include "OriginalAESABI.h"
#include <libkern/crypto/crypto_internal.h>
#include <string.h>
extern "C" {
int host_aks_enabled = 0;
int host_aks_len = 32;
unsigned char host_aks_id[32] = {};
int host_local_mode = -1;
bool native_aks_state_enabled(void) { return host_aks_enabled != 0; }
size_t native_aks_device_id(uint8_t *out, size_t n) {
    if (!out || host_aks_len < 0 || host_aks_len > 32) return 0;
    if (static_cast<size_t>(host_aks_len) > n) return 0;
    memcpy(out, host_aks_id, static_cast<size_t>(host_aks_len));
    return static_cast<size_t>(host_aks_len);
}
int native_aes_local_hardware_selectors(void) { return host_local_mode; }
}
host_crypto_funcs host_crypto_values = {
    reinterpret_cast<void *>(1), reinterpret_cast<void *>(1)};
host_crypto_funcs *g_crypto_funcs = &host_crypto_values;
IOCryptoAccelerator::IOCryptoAccelerator() {}
IOAESAccelerator::IOAESAccelerator() {}
bool IOAESAccelerator::start(IOService *) { return true; }
IOWorkLoop *IOAESAccelerator::getWorkLoop() const { return nullptr; }
IOReturn IOAESAccelerator::callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) {
    return kIOReturnSuccess;
}
const char *IOAESAccelerator::getAlgorithmName() { return "AES-CBC"; }
IOReturn IOAESAccelerator::performAES(void *, void *, task_t, unsigned long long, IOAESIV *,
    IOAESOperation, IOAESKeyData *, IOAESCompletion, void *) { return kIOReturnUnsupported; }
IOReturn IOAESAccelerator::performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long,
    IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long, unsigned long long,
    IOAESCompletion, void *) { return kIOReturnUnsupported; }
bool IOAESAccelerator::isKeySupported(unsigned) { return false; }
unsigned IOAESAccelerator::getSupportedOptions() { return 0; }
IOReturn IOAESAccelerator::performAESQuantum(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::completeAESQuantum(IOAESAcceleratorCommand *) {}
IOReturn IOAESAccelerator::performImmediateAES(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::disableHardwareKey(unsigned) {}
void IOAESAccelerator::createSpecialKeys() {}
IOReturn IOAESAccelerator::_queueLocked(IOAESAcceleratorCommand *) { return kIOReturnUnsupported; }
void IOAESAccelerator::_startCommand() {}
void IOAESAccelerator::_completeAES(IOAESAcceleratorCommand *) {}
"""

# Appended to the (otherwise unmodified) upstream source in each host library.
ENTRY = r"""
#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif
extern "C" {
extern int host_aks_enabled;
extern int host_aks_len;
extern unsigned char host_aks_id[32];
extern int host_local_mode;
}

EXPORT void host_primitive_set(HostPrimitive fn) { host_primitive = fn; }

EXPORT void host_reset_counters(void) {
    native_aes_kat_status = 0;
    native_aes_registered = 0;
    native_aes_interface_status = 0;
    native_aes_completed = 0;
    native_aes_unsupported_key = 0;
    native_aes_last_unsupported_selector = 0;
    native_aes_nonce_key_uses = 0;
    native_aes_fairplay_key_uses = 0;
    native_aes_fairplay_89c_uses = 0;
    native_aes_local_hw_key_uses = 0;
    native_aes_last_unsupported_bits = 0;
    native_aes_key_queries = 0;
    native_aes_refused_queries = 0;
    native_aes_last_refused_query = 0;
    native_aes_bad_requests = 0;
    native_aes_bytes = 0;
    native_aes_ticks = 0;
    host_clock_tick = 0;
    host_unbalanced = false;
}

EXPORT void host_reset_env(void) {
    host_reset_counters();
    host_has_chip = false;
    host_fairplay_flag = false;
    memset(host_chip_bytes, 0, sizeof(host_chip_bytes));
    host_aks_enabled = 0;
    host_aks_len = 32;
    memset(host_aks_id, 0, sizeof(host_aks_id));
    host_local_mode = -1;
}

EXPORT void host_set_chip(const unsigned char *bytes) {
    if (bytes) {
        memcpy(host_chip_bytes, bytes, sizeof(host_chip_bytes));
        host_has_chip = true;
    } else {
        memset(host_chip_bytes, 0, sizeof(host_chip_bytes));
        host_has_chip = false;
    }
}

EXPORT void host_set_fairplay_flag(int present) { host_fairplay_flag = present != 0; }

EXPORT void host_set_aks(int enabled, const unsigned char *id, int len) {
    host_aks_enabled = enabled != 0;
    if (id) memcpy(host_aks_id, id, sizeof(host_aks_id));
    else memset(host_aks_id, 0, sizeof(host_aks_id));
    host_aks_len = len;
}

EXPORT void host_set_local_mode(int mode) { host_local_mode = mode; }
EXPORT int host_unbalanced_state(void) { return host_unbalanced ? 1 : 0; }

EXPORT uint64_t host_stat(int id) {
    switch (id) {
        case 0: return native_aes_kat_status;
        case 1: return native_aes_registered;
        case 2: return native_aes_interface_status;
        case 3: return native_aes_completed;
        case 4: return native_aes_unsupported_key;
        case 5: return native_aes_last_unsupported_selector;
        case 6: return native_aes_nonce_key_uses;
        case 7: return native_aes_fairplay_key_uses;
        case 8: return native_aes_fairplay_89c_uses;
        case 9: return native_aes_local_hw_key_uses;
        case 10: return native_aes_last_unsupported_bits;
        case 11: return native_aes_key_queries;
        case 12: return native_aes_refused_queries;
        case 13: return native_aes_last_refused_query;
        case 14: return native_aes_bad_requests;
        case 15: return native_aes_bytes;
        case 16: return native_aes_ticks;
        default: return 0;
    }
}

EXPORT int host_selftest(void) {
    NativeAES provider;
    host_unbalanced = false;
    gInKnownAnswerTest = true;
    bool ok = knownAnswerTest(&provider);
    gInKnownAnswerTest = false;
    if (host_unbalanced) return -1;
    return ok ? 1 : 0;
}

EXPORT int host_start(void) {
    NativeAES provider;
    host_unbalanced = false;
    bool ok = provider.start(&provider);
    if (host_unbalanced) return -1;
    return ok ? 1 : 0;
}

EXPORT int host_key_supported(unsigned selector) {
    NativeAES provider;
    return provider.isKeySupported(selector) ? 1 : 0;
}

EXPORT int host_derive_device(int kind, unsigned bits, IOAESKeyData *out) {
    if (!out || bits < 8 || bits > 256 || (bits % 8) != 0) return 0;
    const char *label = nullptr;
    size_t labelBytes = 0;
    if (kind == 0) { label = kNonceKeyLabel; labelBytes = sizeof(kNonceKeyLabel); }
    else if (kind == 1) { label = kFairPlayKeyLabel; labelBytes = sizeof(kFairPlayKeyLabel); }
    else if (kind == 2) { label = kFairPlayStreamingKeyLabel; labelBytes = sizeof(kFairPlayStreamingKeyLabel); }
    else return 0;
    memset(out, 0, sizeof(*out));
    return derivedDeviceKey(label, labelBytes, bits, out) ? 1 : 0;
}

EXPORT int host_derive_local(unsigned sel, unsigned bits, IOAESKeyData *out) {
    if (!out || bits < 8 || bits > 256 || (bits % 8) != 0) return 0;
    memset(out, 0, sizeof(*out));
    return deriveLocalHardwareKey(sel, bits, out) ? 1 : 0;
}

EXPORT IOReturn host_perform_raw(unsigned op, unsigned selector, unsigned bits,
                                 const unsigned char *key, IOAESIV *iv,
                                 void *src, void *dst, unsigned long long bytes,
                                 int null_iv, int null_task) {
    NativeAES provider;
    IOAESKeyData k = {};
    k.bits = bits;
    k.selector = selector;
    if (key) {
        unsigned n = bits / 8U;
        if (n > sizeof(k.bytes)) n = sizeof(k.bytes);
        memcpy(k.bytes, key, n);
    }
    host_unbalanced = false;
    return provider.performAES(src, dst, null_task ? 0 : kernel_task, bytes,
        null_iv ? nullptr : iv, static_cast<IOAESOperation>(op), &k, nullptr, nullptr);
}

struct HostCompletion { unsigned count; int status; };
static void host_completion(void *arg, int status) {
    HostCompletion *s = static_cast<HostCompletion *>(arg);
    s->count++;
    s->status = status;
}

EXPORT IOReturn host_perform_desc(unsigned op, unsigned selector, unsigned bits,
                                  const unsigned char *key, IOAESIV *iv,
                                  const unsigned char *src, unsigned long long srclen,
                                  unsigned char *dst, unsigned long long dstlen,
                                  unsigned long long bytes, unsigned long long inoff,
                                  unsigned long long outoff, int null_iv, int use_cb,
                                  unsigned *out_cb_count, int *out_cb_status) {
    NativeAES provider;
    IOAESKeyData k = {};
    k.bits = bits;
    k.selector = selector;
    if (key) {
        unsigned n = bits / 8U;
        if (n > sizeof(k.bytes)) n = sizeof(k.bytes);
        memcpy(k.bytes, key, n);
    }
    IOMemoryDescriptor *in = IOMemoryDescriptor::withAddressRange(
        reinterpret_cast<mach_vm_address_t>(src), static_cast<size_t>(srclen),
        kIODirectionOut, kernel_task);
    IOMemoryDescriptor *out = IOMemoryDescriptor::withAddressRange(
        reinterpret_cast<mach_vm_address_t>(dst), static_cast<size_t>(dstlen),
        kIODirectionIn, kernel_task);
    if (!in || !out) {
        if (in) in->release();
        if (out) out->release();
        return kIOReturnNoMemory;
    }
    HostCompletion c = {0, 0};
    host_unbalanced = false;
    IOReturn r = provider.performAES(in, out, bytes, null_iv ? nullptr : iv,
        static_cast<IOAESOperation>(op), &k, inoff, outoff,
        use_cb ? host_completion : nullptr, use_cb ? &c : nullptr);
    in->release();
    out->release();
    if (out_cb_count) *out_cb_count = c.count;
    if (out_cb_status) *out_cb_status = c.status;
    return r;
}
"""

# The only host adaptation to the compiled source text: the three weak defaults
# cannot be overridden by the harness's strong hook definitions portably.
WEAK_DEFAULTS = [
    ('__attribute__((weak)) bool native_aks_state_enabled(void) { return false; }',
     'bool native_aks_state_enabled(void);'),
    ('__attribute__((weak)) size_t native_aks_device_id(uint8_t *, size_t) { return 0; }',
     'size_t native_aks_device_id(uint8_t *, size_t);'),
    ('__attribute__((weak)) int native_aes_local_hardware_selectors(void) { return -1; }',
     'int native_aes_local_hardware_selectors(void);'),
]


def build_host(root, name, variant_dir):
    inc = root/'include'
    for rel, text in STUBS.items():
        path = inc/rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    code = (variant_dir/'NativeAES.cpp').read_text(encoding='utf-8')
    for old, new in WEAK_DEFAULTS:
        if code.count(old) != 1:
            raise AssertionError('unexpected weak hook definition in host input: ' + old)
        code = code.replace(old, new)
    wrapper = root/(name + '_unit.cpp')
    wrapper.write_text(code + '\n' + ENTRY, encoding='utf-8')
    hooks = root/'host_hooks.cpp'
    hooks.write_text(HOOKS, encoding='utf-8')
    lib = root/('vectors_' + name + ('.dll' if os.name == 'nt' else '.so'))
    cmd = [*compiler(), '-std=c++17', '-shared', '-fPIC', '-fno-rtti', '-fno-exceptions',
           '-Wno-unknown-pragmas', '-I', str(inc), '-I', str(variant_dir),
           str(wrapper), str(hooks), '-o', str(lib)]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=root)
    if result.returncode:
        raise AssertionError('host harness compile failed:\n' + result.stdout + result.stderr)
    return lib


# ---- pure Python AES reference (FIPS 197 / SP 800-38A), no pip dependency ----

SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16)
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = (0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36)


def _xtime(x):
    return ((x << 1) ^ 0x1b) & 0xff if x & 0x80 else x << 1


def _mix_col(a):
    t = a[0] ^ a[1] ^ a[2] ^ a[3]
    return [a[0] ^ t ^ _xtime(a[0] ^ a[1]), a[1] ^ t ^ _xtime(a[1] ^ a[2]),
            a[2] ^ t ^ _xtime(a[2] ^ a[3]), a[3] ^ t ^ _xtime(a[3] ^ a[0])]


def _expand_key(key):
    nk = len(key) // 4
    nr = {4: 10, 6: 12, 8: 14}[nk]
    w = [list(key[4*i:4*i+4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = w[i-1][:]
        if i % nk == 0:
            t = [SBOX[b] for b in (t[1:] + t[:1])]
            t[0] ^= RCON[i // nk]
        elif nk == 8 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i-nk][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[4*r:4*r+4], [])) for r in range(nr + 1)]


def _encrypt_block(block, rk):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    last = len(rk) - 1
    for r in range(1, last + 1):
        s = [SBOX[b] for b in s]
        s = [s[((i // 4 + i % 4) % 4) * 4 + (i % 4)] for i in range(16)]
        if r != last:
            for c in range(4):
                s[4*c:4*c+4] = _mix_col(s[4*c:4*c+4])
        s = [s[i] ^ rk[r][i] for i in range(16)]
    return bytes(s)


def _decrypt_block(block, rk):
    last = len(rk) - 1
    s = [block[i] ^ rk[last][i] for i in range(16)]
    for r in range(last - 1, -1, -1):
        s = [s[((i // 4 - i % 4) % 4) * 4 + (i % 4)] for i in range(16)]
        s = [INV_SBOX[b] for b in s]
        s = [s[i] ^ rk[r][i] for i in range(16)]
        if r != 0:
            for c in range(4):
                a = s[4*c:4*c+4]
                u = _xtime(_xtime(a[0] ^ a[2]))
                v = _xtime(_xtime(a[1] ^ a[3]))
                a = [a[0] ^ u, a[1] ^ v, a[2] ^ u, a[3] ^ v]
                s[4*c:4*c+4] = _mix_col(a)
    return bytes(s)


def _cbc(decrypt, key, iv, data):
    rk = _expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 16):
        block = data[off:off+16]
        if decrypt:
            out += bytes(a ^ b for a, b in zip(_decrypt_block(block, rk), prev))
            prev = block
        else:
            cipher = _encrypt_block(bytes(a ^ b for a, b in zip(block, prev)), rk)
            out += cipher
            prev = cipher
    return bytes(out)


def aes_mode(op, key, iv, data):
    """Return (output, final_iv) for upstream ops 0..5."""
    if op in (0, 1):
        out = _cbc(op == 1, key, iv, data)
        end = out[-16:] if op == 0 else data[-16:]
        return out, end
    rk = _expand_key(key)
    if op in (2, 3):
        fn = _encrypt_block if op == 2 else _decrypt_block
        return b''.join(fn(data[off:off+16], rk) for off in range(0, len(data), 16)), iv
    counter = int.from_bytes(iv, 'big')
    out = bytearray()
    for off in range(0, len(data), 16):
        block = _encrypt_block(counter.to_bytes(16, 'big'), rk)
        out += bytes(a ^ b for a, b in zip(data[off:off+16], block))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out), counter.to_bytes(16, 'big')


def _buf(data=b''):
    b = ct.create_string_buffer(max(1, len(data)))
    if data:
        ct.memmove(b, data, len(data))
    return b


class KeyData(ct.Structure):
    _fields_ = [('bits', ct.c_uint32), ('bytes', ct.c_ubyte * 32), ('selector', ct.c_uint32)]


@requires_source
class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        @CBC
        def primitive(decrypt, key, n, iv, src, blocks, dst):
            try:
                output = _cbc(bool(decrypt), ct.string_at(key, n), ct.string_at(iv, 16),
                              ct.string_at(src, blocks * 16))
                ct.memmove(dst, output, len(output))
                return 0
            except Exception:
                return -1  # exceptions cannot cross a ctypes callback

        cls.primitive = primitive
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        variants = aes.prepare_variants(SOURCE, root)
        cls.software = cls._load(build_host(root, 'software', variants['software']))
        cls.negative = cls._load(build_host(root, 'bad-kat', variants['bad-kat']))

        def release():
            if os.name == 'nt':
                from _ctypes import FreeLibrary
                FreeLibrary(cls.software._handle)
                FreeLibrary(cls.negative._handle)
        cls.addClassCleanup(release)

    @staticmethod
    def _load(lib):
        c = ct.CDLL(str(lib), mode=0 if os.name == 'nt' else os.RTLD_LOCAL)
        c.host_primitive_set.argtypes = [CBC]
        c.host_primitive_set.restype = None
        c.host_reset_env.argtypes = []
        c.host_reset_env.restype = None
        c.host_reset_counters.argtypes = []
        c.host_reset_counters.restype = None
        c.host_set_chip.argtypes = [PTR]
        c.host_set_chip.restype = None
        c.host_set_fairplay_flag.argtypes = [ct.c_int]
        c.host_set_fairplay_flag.restype = None
        c.host_set_aks.argtypes = [ct.c_int, PTR, ct.c_int]
        c.host_set_aks.restype = None
        c.host_set_local_mode.argtypes = [ct.c_int]
        c.host_set_local_mode.restype = None
        c.host_unbalanced_state.argtypes = []
        c.host_unbalanced_state.restype = ct.c_int
        c.host_stat.argtypes = [ct.c_int]
        c.host_stat.restype = ct.c_ulonglong
        c.host_selftest.argtypes = []
        c.host_selftest.restype = ct.c_int
        c.host_start.argtypes = []
        c.host_start.restype = ct.c_int
        c.host_key_supported.argtypes = [UINT]
        c.host_key_supported.restype = ct.c_int
        c.host_derive_device.argtypes = [ct.c_int, UINT, PTR]
        c.host_derive_device.restype = ct.c_int
        c.host_derive_local.argtypes = [UINT, UINT, PTR]
        c.host_derive_local.restype = ct.c_int
        c.host_perform_raw.argtypes = [UINT, UINT, UINT, PTR, PTR, PTR, PTR, U64, ct.c_int, ct.c_int]
        c.host_perform_raw.restype = UINT
        c.host_perform_desc.argtypes = [UINT, UINT, UINT, PTR, PTR, PTR, U64, PTR, U64, U64,
                                        U64, U64, ct.c_int, ct.c_int, PTR, PTR]
        c.host_perform_desc.restype = UINT
        return c

    def setUp(self):
        for lib in (self.software, self.negative):
            lib.host_primitive_set(self.primitive)
            lib.host_reset_env()

    # ---- small host-control helpers ----

    def stat(self, lib, index):
        return int(lib.host_stat(index))

    def set_chip(self, lib, chip=CHIP):
        lib.host_set_chip(ct.cast(_buf(chip), PTR) if chip is not None else None)

    def set_aks(self, lib, enabled=True, identity=AKS, length=32):
        if identity is None:
            lib.host_set_aks(int(enabled), None, length)
        else:
            b = identity.ljust(32, b'\x00')[:32]
            lib.host_set_aks(int(enabled), ct.cast(_buf(b), PTR), length)

    def derive_device(self, lib, kind, bits):
        out = KeyData()
        rc = lib.host_derive_device(kind, bits, ct.cast(ct.byref(out), PTR))
        raw = bytes(out.bytes)
        return rc, out.bits, raw[:bits // 8], raw, out.selector

    def derive_local(self, lib, sel, bits):
        out = KeyData()
        rc = lib.host_derive_local(sel, bits, ct.cast(ct.byref(out), PTR))
        raw = bytes(out.bytes)
        return rc, out.bits, raw[:bits // 8], raw, out.selector

    def run_raw(self, lib, op, selector, bits, key, iv, data, inplace=False,
                null_iv=False, null_task=False):
        src = _buf(data)
        dst = src if inplace else _buf(b'\x00' * len(data))
        keyb = _buf(key) if key is not None else None
        ivb = ct.create_string_buffer(iv, 16) if (iv is not None and not null_iv) else None
        rc = lib.host_perform_raw(op, selector, bits,
                                  ct.cast(keyb, PTR) if keyb is not None else None,
                                  ct.cast(ivb, PTR) if ivb is not None else None,
                                  ct.cast(src, PTR), ct.cast(dst, PTR), len(data),
                                  int(null_iv or iv is None), int(null_task))
        return (int(rc), bytes(dst.raw[:len(data)]),
                bytes(ivb.raw[:16]) if ivb is not None else None)

    def run_desc(self, lib, op, selector, bits, key, iv, src_data, dstlen=None,
                 nbytes=None, inoff=0, outoff=0, null_iv=False, use_cb=True,
                 dst_fill=None):
        dstlen = len(src_data) if dstlen is None else dstlen
        nbytes = len(src_data) if nbytes is None else nbytes
        srcb = _buf(src_data)
        fill = dst_fill if dst_fill is not None else b'\x00' * dstlen
        assert len(fill) == dstlen
        dstb = _buf(fill)
        keyb = _buf(key) if key is not None else None
        ivb = ct.create_string_buffer(iv, 16) if (iv is not None and not null_iv) else None
        cb_count, cb_status = ct.c_uint(0), ct.c_int(0)
        rc = lib.host_perform_desc(op, selector, bits,
                                   ct.cast(keyb, PTR) if keyb is not None else None,
                                   ct.cast(ivb, PTR) if ivb is not None else None,
                                   ct.cast(srcb, PTR), len(src_data),
                                   ct.cast(dstb, PTR), dstlen, nbytes, inoff, outoff,
                                   int(null_iv or iv is None), int(use_cb),
                                   ct.cast(ct.byref(cb_count), PTR),
                                   ct.cast(ct.byref(cb_status), PTR))
        return (int(rc), bytes(dstb.raw[:dstlen]),
                bytes(ivb.raw[:16]) if ivb is not None else None,
                int(cb_count.value), int(cb_status.value))

    def assert_balanced(self, lib):
        self.assertEqual(lib.host_unbalanced_state(), 0)

    # ---- tests ----

    def test_kat_controls(self):
        lib = self.software
        self.assertEqual(lib.host_selftest(), 1)
        self.assertEqual(self.stat(lib, INTERFACE), 1)
        self.assert_balanced(lib)

        lib.host_reset_counters()
        self.assertEqual(lib.host_start(), 1)
        self.assertEqual(self.stat(lib, KAT), 1)
        self.assertEqual(self.stat(lib, REGISTERED), 1)
        self.assertEqual(self.stat(lib, INTERFACE), 1)
        for index in (UNSUPPORTED, LAST_UNSUP_SEL, LAST_UNSUP_BITS, KEY_QUERIES,
                      REFUSED_QUERIES, LAST_REFUSED_QUERY, BAD_REQUESTS, LOCAL_HW_USES,
                      NONCE_USES, FAIRPLAY_USES, FAIRPLAY_89C_USES):
            self.assertEqual(self.stat(lib, index), 0, index)
        # start() does not clear the completed/bytes/ticks telemetry.  The
        # interface KAT performs three successful selector-0 requests.
        self.assertEqual(self.stat(lib, COMPLETED), 3)
        self.assertEqual(self.stat(lib, BYTES), 3 * 64)
        self.assertGreater(self.stat(lib, TICKS), 0)
        self.assert_balanced(lib)

        # The KAT guard must keep selector 2001 unsupported even when chip
        # identity and local hardware selector emulation are configured.
        for setup in ('chip_local_mode', 'chip_chosen_flag', 'aks_local_mode'):
            with self.subTest(setup=setup):
                lib.host_reset_env()
                lib.host_primitive_set(self.primitive)
                if setup == 'aks_local_mode':
                    self.set_aks(lib)
                    lib.host_set_local_mode(1)
                else:
                    self.set_chip(lib)
                    if setup == 'chip_local_mode':
                        lib.host_set_local_mode(1)
                    else:
                        lib.host_set_fairplay_flag(1)
                self.assertEqual(lib.host_selftest(), 1)
                lib.host_reset_counters()
                self.assertEqual(lib.host_start(), 1)
                self.assertEqual(self.stat(lib, KAT), 1)
                self.assertEqual(self.stat(lib, REGISTERED), 1)
                self.assertEqual(self.stat(lib, LOCAL_HW_USES), 0)
                self.assert_balanced(lib)

        neg = self.negative
        self.assertEqual(neg.host_selftest(), 0)
        self.assert_balanced(neg)
        neg.host_reset_counters()
        self.assertEqual(neg.host_start(), 0)
        self.assertEqual(self.stat(neg, KAT), 2)
        self.assertEqual(self.stat(neg, REGISTERED), 0)
        self.assert_balanced(neg)

    def test_modes(self):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ModuleNotFoundError:
            Cipher = None
        lib = self.software
        plain = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a') * 257  # crosses 4096
        keys = ('2b7e151628aed2a6abf7158809cf4f3c',
                '8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b',
                '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4')
        for op, first in [(0, '7649abac8119b246cee98e9b12e9197d'),
                          (2, '3ad77bb40d7a3660a89ecaf32466ef97'),
                          (4, '874d6191b620e3261bef6864990db6ce')]:
            iv = bytes(range(240, 256)) if op == 4 else bytes(range(16))
            for text in keys:
                key = bytes.fromhex(text)
                bits = len(key) * 8
                with self.subTest(op=op, bits=bits):
                    expected, end = aes_mode(op, key, iv, plain)
                    if len(key) == 16:
                        self.assertEqual(expected[:16].hex(), first)
                    # Optional independent library cross-check of the Python reference.
                    if Cipher is not None:
                        mode = {0: modes.CBC(iv), 2: modes.ECB(), 4: modes.CTR(iv)}[op]
                        enc = Cipher(algorithms.AES(key), mode).encryptor()
                        self.assertEqual(expected, enc.update(plain) + enc.finalize())

                    rc, out, ivout = self.run_raw(lib, op, 0, bits, key, iv, plain)
                    self.assertEqual((rc, out, ivout), (0, expected, end))
                    rc, out, ivout, cc, cs = self.run_desc(lib, op, 0, bits, key, iv, plain)
                    self.assertEqual((rc, out, ivout, cc, cs), (0, expected, end, 1, 0))

                    rc, dec, ivout = self.run_raw(lib, op + 1, 0, bits, key, iv, expected, inplace=True)
                    self.assertEqual((rc, dec, ivout), (0, plain, end))
                    rc, dec, ivout, cc, cs = self.run_desc(lib, op + 1, 0, bits, key, iv, expected)
                    self.assertEqual((rc, dec, ivout, cc, cs), (0, plain, end, 1, 0))
        self.assertEqual(self.stat(lib, COMPLETED), 3 * 3 * 4)
        self.assertEqual(self.stat(lib, BYTES), 3 * 3 * 4 * len(plain))
        self.assertGreater(self.stat(lib, TICKS), 0)
        self.assertEqual(self.stat(lib, UNSUPPORTED), 0)
        self.assertEqual(self.stat(lib, NONCE_USES), 0)
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 0)
        self.assert_balanced(lib)

    def test_rejections(self):
        lib = self.software
        iv = bytes(range(16))
        for op, bits, keylen, length, error in [(0, 120, 15, 16, 0xe00002c2),
                                                (0, 128, 16, 15, 0xe00002c2),
                                                (6, 128, 16, 16, 0xe00002c7)]:
            with self.subTest(op=op, bits=bits, length=length):
                lib.host_reset_counters()
                data = b'X' * length
                rc, out, ivout = self.run_raw(lib, op, 0, bits, bytes(keylen), iv, data, inplace=True)
                self.assertEqual((rc, out, ivout), (error, data, iv))
                if error == 0xe00002c2:
                    self.assertGreaterEqual(self.stat(lib, BAD_REQUESTS), 1)
                else:
                    self.assertEqual(self.stat(lib, UNSUPPORTED), 1)
                    self.assertEqual(self.stat(lib, BAD_REQUESTS), 0)
                self.assert_balanced(lib)

        # Empty request, null task, and malformed descriptor offsets/lengths.
        lib.host_reset_counters()
        rc, out, ivout = self.run_raw(lib, 0, 0, 128, bytes(16), iv, b'')
        self.assertEqual((rc, ivout), (0xe00002c2, iv))
        self.assertEqual(self.stat(lib, BAD_REQUESTS), 1)

        lib.host_reset_counters()
        rc, out, ivout = self.run_raw(lib, 0, 0, 128, bytes(16), iv, b'Y' * 16,
                                      inplace=True, null_task=True)
        self.assertEqual((rc, out, ivout), (0xe00002c2, b'Y' * 16, iv))
        self.assertEqual(self.stat(lib, BAD_REQUESTS), 1)

        lib.host_reset_counters()
        rc, out, ivout, cc, cs = self.run_desc(lib, 0, 0, 128, bytes(16), iv, b'A' * 20,
                                               dstlen=32, nbytes=16, inoff=8, dst_fill=b'Z' * 32)
        self.assertEqual((rc, out, ivout, cc, cs), (0xe00002c2, b'Z' * 32, iv, 0, 0))
        self.assertEqual(self.stat(lib, BAD_REQUESTS), 1)
        self.assertEqual(self.stat(lib, COMPLETED), 0)

        lib.host_reset_counters()
        rc, out, ivout, cc, cs = self.run_desc(lib, 0, 0, 128, bytes(16), iv, b'A' * 20,
                                               dstlen=32, nbytes=16, outoff=20, dst_fill=b'Z' * 32)
        self.assertEqual((rc, out, ivout, cc, cs), (0xe00002c2, b'Z' * 32, iv, 0, 0))
        self.assertEqual(self.stat(lib, BAD_REQUESTS), 1)

        lib.host_reset_counters()
        rc, out, ivout, cc, cs = self.run_desc(lib, 0, 0, 128, bytes(16), iv, b'A' * 20,
                                               dstlen=32, nbytes=20, dst_fill=b'Z' * 32)
        self.assertEqual((rc, out, ivout, cc, cs), (0xe00002c2, b'Z' * 32, iv, 0, 0))
        self.assertEqual(self.stat(lib, BAD_REQUESTS), 1)

        # Null IV is legal: chaining starts at zero and no IV is written back.
        rc, out, ivout = self.run_raw(lib, 0, 0, 128, bytes(range(16)), None, b'Q' * 32, null_iv=True)
        self.assertEqual((rc, ivout), (0, None))
        self.assertEqual(out, aes_mode(0, bytes(range(16)), bytes(16), b'Q' * 32)[0])

    def test_key_support(self):
        lib = self.software

        # No identity: only selector 0 (masked) is accepted.
        lib.host_reset_counters()
        for sel, expected in [(0, 1), (0x8a4, 0), (0x899, 0), (0x89c, 0),
                              (0x8a1, 0), (1000, 0), (2001, 0)]:
            self.assertEqual(lib.host_key_supported(sel), expected, hex(sel))
        self.assertEqual(self.stat(lib, KEY_QUERIES), 7)
        self.assertEqual(self.stat(lib, REFUSED_QUERIES), 6)
        self.assertEqual(self.stat(lib, LAST_REFUSED_QUERY), 2001)

        # Chip identity, local hardware selectors disabled by default.
        lib.host_reset_counters()
        self.set_chip(lib)
        for sel, expected in [(0, 1), (0x8a4, 1), (0x899, 1), (0x89c, 1),
                              (0x80000000, 1), (0x800008a4, 0), (0x80000899, 0),
                              (0x8000089c, 0), (0x8a1, 0), (1000, 0), (1001, 0),
                              (2000, 0), (2001, 0), (2100, 0), (2999, 0), (3000, 0),
                              (3100, 0), (4004, 0), (999, 0), (3001, 0), (4005, 0),
                              (0x7fffffff, 0), (0xffffffff, 0)]:
            self.assertEqual(lib.host_key_supported(sel), expected, hex(sel))

        # Broad local selectors become available only with an identity and the
        # chosen flag while native_aes_local_hardware_selectors() is -1.
        lib.host_reset_counters()
        self.set_chip(lib)
        lib.host_set_fairplay_flag(1)
        local_ok = [1000, 1001, 2000, 2001, 2100, 2209, 2201, 2204, 2212, 2999,
                    3000, 3100, 3103, 4000, 4004, 0x8a1, 0x8a4, 0x899, 0x89c,
                    0x800008a4, 0x80000899, 0x8000089c]
        local_bad = [999, 1002, 1999, 2099, 3001, 3099, 3104, 3999, 4005,
                     0x7fffffff, 0xffffffff]
        for sel in local_ok:
            self.assertEqual(lib.host_key_supported(sel), 1, hex(sel))
        for sel in local_bad:
            self.assertEqual(lib.host_key_supported(sel), 0, hex(sel))

        # native_aes_local_hardware_selectors(): >=0 overrides the chosen flag.
        lib.host_reset_counters()
        lib.host_set_local_mode(0)
        for sel in (1000, 2001, 0x8a1):
            self.assertEqual(lib.host_key_supported(sel), 0, hex(sel))
        self.assertEqual(lib.host_key_supported(0x8a4), 1)

        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_chip(lib)
        lib.host_set_local_mode(1)
        for sel in (1000, 2001, 0x8a1, 2100, 2999, 3000, 3103, 4004):
            self.assertEqual(lib.host_key_supported(sel), 1, hex(sel))
        lib.host_set_local_mode(-1)
        for sel in (1000, 2001, 0x8a1):
            self.assertEqual(lib.host_key_supported(sel), 0, hex(sel))

        # AKS hook identity: requires state enabled, exactly 32 returned bytes
        # and a non-zero device id; special selectors then become supported.
        for name, enabled, identity, length, expected in [
            ('aks', True, AKS, 32, 1),
            ('zero-id', True, bytes(32), 32, 0),
            ('short-id', True, AKS, 16, 0),
            ('state-off', False, AKS, 32, 0),
        ]:
            with self.subTest(name=name):
                lib.host_reset_env()
                lib.host_primitive_set(self.primitive)
                self.set_aks(lib, enabled, identity, length)
                for sel in (0x8a4, 0x899, 0x89c):
                    self.assertEqual(lib.host_key_supported(sel), expected, hex(sel))
                self.assertEqual(lib.host_key_supported(0), 1)

    def test_derived_keys(self):
        lib = self.software

        # No identity: derivation fails and the zeroed output stays unused.
        for kind in range(3):
            for bits in (128, 256):
                rc, out_bits, key, raw, sel = self.derive_device(lib, kind, bits)
                self.assertEqual((rc, key, out_bits, sel), (0, bytes(bits // 8), 0, 0))
        for bits in (128, 192, 256):
            rc, out_bits, key, raw, sel = self.derive_local(lib, 1000, bits)
            self.assertEqual((rc, key, out_bits, sel), (0, bytes(bits // 8), 0, 0))

        # Chip-only identity: SHA-256(label including NUL || 8-byte chip id).
        self.set_chip(lib)
        for kind in range(3):
            for bits in (128, 256):
                with self.subTest(kind=kind, bits=bits, identity='chip'):
                    rc, out_bits, key, raw, sel = self.derive_device(lib, kind, bits)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out_bits, bits)
                    self.assertEqual(sel, 0)
                    self.assertEqual(key, device_key(kind, bits, CHIP))
                    self.assertEqual(raw[bits // 8:], b'\x00' * (32 - bits // 8))
        for sel in (1000, 2001, 0x8a1, 0x8a4, 2999, 3103, 4004):
            for bits in (128, 192, 256):
                with self.subTest(sel=hex(sel), bits=bits, identity='chip'):
                    rc, out_bits, key, raw, out_sel = self.derive_local(lib, sel, bits)
                    self.assertEqual((rc, out_bits, out_sel), (1, bits, 0))
                    self.assertEqual(key, local_key(sel, bits, CHIP))
                    self.assertEqual(raw[bits // 8:], b'\x00' * (32 - bits // 8))

        # AKS-only identity (32 bytes) is used by both derivation helpers.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_aks(lib)
        for kind in range(3):
            rc, out_bits, key, raw, sel = self.derive_device(lib, kind, 128)
            self.assertEqual((rc, out_bits, sel), (1, 128, 0))
            self.assertEqual(key, device_key(kind, 128, AKS))
        rc, out_bits, key, raw, sel = self.derive_local(lib, 2001, 256)
        self.assertEqual((rc, out_bits, sel), (1, 256, 0))
        self.assertEqual(key, local_key(2001, 256, AKS))

        # With both identities present: device keys prefer the chip id, while
        # local hardware keys prefer the AKS device id.
        self.set_chip(lib)
        for kind in range(3):
            rc, out_bits, key, raw, sel = self.derive_device(lib, kind, 128)
            self.assertEqual((rc, key), (1, device_key(kind, 128, CHIP)))
        rc, out_bits, key, raw, sel = self.derive_local(lib, 1000, 128)
        self.assertEqual((rc, key), (1, local_key(1000, 128, AKS)))
        rc, out_bits, key, raw, sel = self.derive_local(lib, 0x8a4, 256)
        self.assertEqual((rc, key), (1, local_key(0x8a4, 256, AKS)))

    def test_special_selector_perform(self):
        lib = self.software
        iv0 = bytes(range(16))
        data = bytes(range(32))
        key128 = bytes(16)

        self.set_chip(lib)
        # 0x8a4 (2212): boot nonce entangling key, 128-bit only.
        rc, out, ivout = self.run_raw(lib, 0, 0x8a4, 128, key128, iv0, data)
        expected = aes_mode(0, device_key(0, 128, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, NONCE_USES), 1)
        self.assertEqual(self.stat(lib, COMPLETED), 1)
        self.assertEqual(self.stat(lib, BYTES), len(data))
        self.assertGreater(self.stat(lib, TICKS), 0)

        # Descriptor overload, offsets and completion callback.
        src = b'\x5a' * 16 + data + b'\xa5' * 16
        rc, full, ivout, cc, cs = self.run_desc(lib, 0, 0x8a4, 128, key128, iv0, src,
                                                dstlen=64, nbytes=32, inoff=16, outoff=32,
                                                dst_fill=b'\xa5' * 64)
        self.assertEqual((rc, cc, cs), (0, 1, 0))
        self.assertEqual(full[:32], b'\xa5' * 32)
        self.assertEqual(full[32:64], expected[0])
        self.assertEqual(ivout, expected[1])
        self.assertEqual(self.stat(lib, NONCE_USES), 2)
        self.assertEqual(self.stat(lib, COMPLETED), 2)

        # 0x899 (2201): FairPlay local, 128-bit; 0x89c (2204): 128/256-bit.
        rc, out, ivout = self.run_raw(lib, 0, 0x899, 128, key128, iv0, data)
        self.assertEqual(out, aes_mode(0, device_key(1, 128, CHIP), iv0, data)[0])
        self.assertEqual((rc, self.stat(lib, FAIRPLAY_USES)), (0, 1))

        rc, out, ivout = self.run_raw(lib, 0, 0x89c, 128, key128, iv0, data)
        self.assertEqual(out, aes_mode(0, device_key(2, 128, CHIP), iv0, data)[0])
        self.assertEqual((rc, self.stat(lib, FAIRPLAY_89C_USES)), (0, 1))

        rc, out, ivout = self.run_raw(lib, 0, 0x89c, 256, bytes(32), iv0, data)
        self.assertEqual(out, aes_mode(0, device_key(2, 256, CHIP), iv0, data)[0])
        self.assertEqual((rc, self.stat(lib, FAIRPLAY_89C_USES)), (0, 2))

        # Disabled local emulation: wrong key lengths are refused before any
        # derive and never invoke the callback.
        lib.host_reset_counters()
        for selector, bits, counter in [(0x899, 256, FAIRPLAY_USES),
                                        (0x8a4, 256, NONCE_USES),
                                        (0x89c, 192, FAIRPLAY_89C_USES)]:
            with self.subTest(selector=hex(selector), bits=bits):
                before = self.stat(lib, counter)
                rc, out, ivout, cc, cs = self.run_desc(
                    lib, 0, selector, bits, bytes(32), iv0, data,
                    dstlen=32, dst_fill=b'\x00' * 32)
                self.assertEqual((rc, out, ivout, cc, cs), (0xe00002c7, bytes(32), iv0, 0, 0))
                self.assertEqual(self.stat(lib, counter), before)
        self.assertEqual(self.stat(lib, UNSUPPORTED), 3)
        self.assertEqual(self.stat(lib, LAST_UNSUP_SEL), 0x89c)
        self.assertEqual(self.stat(lib, LAST_UNSUP_BITS), 192)

        # Raw high-bit selector is not one of the exact hardware selectors.
        lib.host_reset_counters()
        before = self.stat(lib, NONCE_USES)
        rc, out, ivout, cc, cs = self.run_desc(lib, 0, 0x800008a4, 128, key128, iv0, data,
                                               dstlen=32, dst_fill=b'\x00' * 32)
        self.assertEqual((rc, out, ivout, cc, cs), (0xe00002c7, bytes(32), iv0, 0, 0))
        self.assertEqual(self.stat(lib, NONCE_USES), before)
        self.assertEqual(self.stat(lib, LAST_UNSUP_SEL), 0x800008a4)
        self.assertEqual(self.stat(lib, LAST_UNSUP_BITS), 128)

        # No identity: 0x8a4 is refused, buffers and callback untouched.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        rc, out, ivout = self.run_raw(lib, 0, 0x8a4, 128, key128, iv0, data, inplace=False)
        self.assertEqual((rc, out, ivout), (0xe00002c7, bytes(32), iv0))
        self.assertEqual(self.stat(lib, NONCE_USES), 0)
        self.assertEqual(self.stat(lib, UNSUPPORTED), 1)
        self.assertEqual(self.stat(lib, LAST_UNSUP_SEL), 0x8a4)
        self.assertEqual(self.stat(lib, LAST_UNSUP_BITS), 128)
        self.assertEqual(lib.host_key_supported(0x8a4), 0)
        self.assertEqual(self.stat(lib, NONCE_USES), 0)

        # AKS-only identity drives the derived key when unique-chip-id is absent.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_aks(lib)
        rc, out, ivout = self.run_raw(lib, 0, 0x8a4, 128, key128, iv0, data)
        expected = aes_mode(0, device_key(0, 128, AKS), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, NONCE_USES), 1)

        # With both identities, the nonce key is derived from the chip id.
        self.set_chip(lib)
        self.assertEqual(self.run_raw(lib, 0, 0x8a4, 128, key128, iv0, data)[1],
                         aes_mode(0, device_key(0, 128, CHIP), iv0, data)[0])

        # Masked selector 0x80000000 behaves as selector 0 (raw software key).
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        rc, out, ivout = self.run_raw(lib, 0, 0x80000000, 128, bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c'), iv0, data)
        expected = aes_mode(0, bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c'), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, NONCE_USES), 0)
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 0)

    def test_local_hardware_selectors(self):
        lib = self.software
        iv0 = bytes(range(16))
        data = bytes(range(32))
        key128 = bytes(16)

        # Chip present, default local selector mode (-1) and no chosen flag.
        self.set_chip(lib)
        lib.host_reset_counters()
        for sel in (1000, 2001, 0x8a1):
            rc, out, ivout = self.run_raw(lib, 0, sel, 128, key128, iv0, data)
            self.assertEqual((rc, out, ivout), (0xe00002c7, bytes(32), iv0), hex(sel))
        self.assertEqual(self.stat(lib, UNSUPPORTED), 3)
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 0)
        self.assertEqual(self.stat(lib, LAST_UNSUP_SEL), 0x8a1)
        self.assertEqual(self.stat(lib, LAST_UNSUP_BITS), 128)

        # /chosen/fairplay-local-selectors enables broad local derivation.
        lib.host_reset_counters()
        lib.host_set_fairplay_flag(1)
        rc, out, ivout = self.run_raw(lib, 0, 1000, 128, key128, iv0, data)
        expected = aes_mode(0, local_key(1000, 128, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 1)
        self.assertEqual(self.stat(lib, COMPLETED), 1)

        rc, out, ivout = self.run_raw(lib, 0, 2001, 256, bytes(32), iv0, data)
        expected = aes_mode(0, local_key(2001, 256, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 2)

        rc, out, ivout = self.run_raw(lib, 0, 0x8a1, 192, bytes(24), iv0, data)
        expected = aes_mode(0, local_key(0x8a1, 192, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 3)

        rc, full, ivout, cc, cs = self.run_desc(lib, 0, 1001, 128, key128, iv0,
                                                b'\x5a' * 16 + data + b'\xa5' * 16,
                                                dstlen=64, nbytes=32, inoff=16, outoff=32,
                                                dst_fill=b'\xa5' * 64)
        expected = aes_mode(0, local_key(1001, 128, CHIP), iv0, data)
        self.assertEqual((rc, cc, cs), (0, 1, 0))
        self.assertEqual(full[32:64], expected[0])
        self.assertEqual(full[:32], b'\xa5' * 32)
        self.assertEqual(ivout, expected[1])
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 4)

        # Exact special selectors still take the device-key branches; a wrong
        # bit length for 0x8a4 falls through to local derivation when enabled.
        rc, out, ivout = self.run_raw(lib, 0, 0x8a4, 128, key128, iv0, data)
        self.assertEqual(out, aes_mode(0, device_key(0, 128, CHIP), iv0, data)[0])
        self.assertEqual((self.stat(lib, NONCE_USES), self.stat(lib, LOCAL_HW_USES)), (1, 4))

        rc, out, ivout = self.run_raw(lib, 0, 0x8a4, 256, bytes(32), iv0, data)
        expected = aes_mode(0, local_key(0x8a4, 256, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual((self.stat(lib, NONCE_USES), self.stat(lib, LOCAL_HW_USES)), (1, 5))

        rc, out, ivout = self.run_raw(lib, 0, 0x800008a4, 128, key128, iv0, data)
        expected = aes_mode(0, local_key(0x8a4, 128, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual((self.stat(lib, NONCE_USES), self.stat(lib, LOCAL_HW_USES)), (1, 6))

        # 0x899 with 256 bits falls through to the local branch when enabled.
        rc, out, ivout = self.run_raw(lib, 0, 0x899, 256, bytes(32), iv0, data)
        expected = aes_mode(0, local_key(0x899, 256, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual((self.stat(lib, FAIRPLAY_USES), self.stat(lib, LOCAL_HW_USES)), (0, 7))

        # Explicit hook mode overrides the chosen flag.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_chip(lib)
        lib.host_set_fairplay_flag(1)
        lib.host_set_local_mode(0)
        rc, out, ivout = self.run_raw(lib, 0, 1000, 128, key128, iv0, data)
        self.assertEqual((rc, out, ivout), (0xe00002c7, bytes(32), iv0))
        self.assertEqual(lib.host_key_supported(1000), 0)

        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_chip(lib)
        lib.host_set_local_mode(1)
        rc, out, ivout = self.run_raw(lib, 0, 1000, 128, key128, iv0, data)
        expected = aes_mode(0, local_key(1000, 128, CHIP), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 1)

        # Both identities: deriveLocalHardwareKey prefers the AKS id.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        self.set_chip(lib)
        self.set_aks(lib)
        lib.host_set_local_mode(1)
        rc, out, ivout = self.run_raw(lib, 0, 1000, 128, key128, iv0, data)
        expected = aes_mode(0, local_key(1000, 128, AKS), iv0, data)
        self.assertEqual((rc, out, ivout), (0, expected[0], expected[1]))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 1)

        # No identity at all: local derivation fails and the request is refused.
        lib.host_reset_env()
        lib.host_primitive_set(self.primitive)
        lib.host_set_local_mode(1)
        lib.host_set_fairplay_flag(1)
        rc, out, ivout = self.run_raw(lib, 0, 1000, 128, key128, iv0, data)
        self.assertEqual((rc, out, ivout), (0xe00002c7, bytes(32), iv0))
        self.assertEqual(self.stat(lib, LOCAL_HW_USES), 0)
        self.assertEqual(self.stat(lib, UNSUPPORTED), 1)
        self.assertEqual(lib.host_key_supported(1000), 0)
        self.assert_balanced(lib)


if __name__ == '__main__':
    unittest.main()
