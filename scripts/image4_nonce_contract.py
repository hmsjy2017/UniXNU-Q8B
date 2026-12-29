#!/usr/bin/env python3
"""Read-only static contract of Image4's EL2 nonce entanglement AES call (Q8B, 26C5035r).

The tool verifies the exact kernel cache SHA-256, the two Image4 kext entries and
the pinned symbol addresses before disassembling anything.  Anything that cannot
be established from the pinned bytes is reported as "unknown".  kc_image and
capstone are imported lazily on first use so host-only CI can skip the tests
when the pinned kit or capstone is unavailable.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT_DIR_NAME = 'XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30'

# kc_image and capstone are imported lazily so the host-only test suite can be
# discovered on machines without the pinned kit or capstone (they skip there).
kc_image = None
Cs = None
CS_ARCH_ARM64 = None
CS_MODE_ARM = None


def _candidate_dirs():
    dirs = [ROOT / 'out' / 'tools', ROOT / 'out' / KIT_DIR_NAME]
    unixnu = os.environ.get('UNIXNU')
    if unixnu:
        dirs.append(Path(unixnu) / 'kits' / 'XnuPrelink')
    dirs.append(ROOT.parent / 'UniXNU' / 'kits' / 'XnuPrelink')
    dirs.extend(sorted((ROOT / 'out').glob('XnuPrelink-*')))
    seen = []
    for path in dirs:
        if path.is_dir() and str(path) not in seen:
            seen.append(str(path))
    return seen


def _import_dependency(name, candidates=None):
    """Import *name* from the caller's environment or a pinned local cache."""
    for path in (candidates if candidates is not None else _candidate_dirs()):
        if path not in sys.path:
            sys.path.insert(0, path)
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name not in (name, name.split('.')[0]):
            raise
        raise ContractError(
            f'missing dependency {name!r}; set PYTHONPATH to out/tools and the pinned '
            f'XnuPrelink kit (expected under out/{KIT_DIR_NAME})') from exc


def _load_dependencies():
    """Resolve kc_image and capstone on first use; never at module import."""
    global kc_image, Cs, CS_ARCH_ARM64, CS_MODE_ARM
    if kc_image is None:
        kc_image = _import_dependency('kc_image')
    if Cs is None:
        capstone = _import_dependency('capstone')
        Cs, CS_ARCH_ARM64, CS_MODE_ARM = capstone.Cs, capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
    return kc_image, Cs

DEFAULT_CACHE = ROOT / 'out/v07/ipsw/26C5035r/kernelcache.decompressed'
CACHE_SHA256 = 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9'
CACHE_SIZE = 124518400
KERNEL_BASE = 0xfffffe0007004000

APPLE_IMAGE4 = 'com.apple.security.AppleImage4'
IMAGE4 = 'com.apple.security.Image4'
KERNEL = 'com.apple.kernel'
CRYPTO_FAMILY = 'com.apple.iokit.IOCryptoAcceleratorFamily'

ENTRIES = {
    APPLE_IMAGE4: (0xfffffe00074dd3a0, 0x4d93a0),
    IMAGE4: (0xfffffe0007c83550, 0xc7f550),
    KERNEL: (0xfffffe000700c000, 0x8000),
    CRYPTO_FAMILY: (0xfffffe0007a4dba0, 0xa49ba0),
}

# friendly name -> (mangled symbol, pinned address)
PINS = {
    APPLE_IMAGE4: {
        'darwin_el2_entangle_nonce': ('__ZL26_darwin_el2_entangle_noncePK7_expertPK5_chipjPK6_noncePS5_', 0xfffffe00095922e4),
        'darwin_el2_query_nonce': ('__ZL23_darwin_el2_query_noncePK7_expertPK5_chipjP6_nonce', 0xfffffe00095921e4),
        'darwin_el2_read_storage': ('__ZL24_darwin_el2_read_storagePK7_expertPKcPvPm', 0xfffffe0009592828),
        'darwin_el2_write_storage': ('__ZL25_darwin_el2_write_storagePK7_expertPKcPKvm', 0xfffffe0009592838),
        'darwin_el2_sync_storage': ('__ZL24_darwin_el2_sync_storagePK7_expert22expert_sync_strategy_t', 0xfffffe0009592840),
        'darwin_el2_get_magazine': ('__ZL24_darwin_el2_get_magazinePK7_expert', 0xfffffe0009593148),
        'expert_entangle_nonce': ('_expert_entangle_nonce', 0xfffffe00095968c0),
        'expert_query_nonce': ('_expert_query_nonce', 0xfffffe00095968b0),
        'expert_get_magazine': ('_expert_get_magazine', 0xfffffe0009596920),
        'image4_kernel_v2_complete': ('_image4_kernel_v2_complete', 0xfffffe0009591364),
        'darwin_el2_query_property_digest': ('__ZL33_darwin_el2_query_property_digestPK7_expertPK5_chipPK9_propertyP7_digest', 0xfffffe0009592cc8),
        'darwin_el2_boot': ('__ZL16_darwin_el2_bootPK7_expert', 0xfffffe00095915fc),
        'darwin_el2_init': ('__ZL16_darwin_el2_initPK7_expert', 0xfffffe00095913a8),
        'entangle_cold_1': ('__ZL26_darwin_el2_entangle_noncePK7_expertPK5_chipjPK6_noncePS5_.cold.1', 0xfffffe00095a565c),
        'panic_npx': ('__ZL11__panic_npxPKcz', 0xfffffe00095a4870),
    },
    IMAGE4: {
        'magazineInit': ('_magazineInit', 0xfffffe000b50bbd8),
        'magazineInitSlots': ('_magazineInitSlots', 0xfffffe000b50bedc),
        'magazineEntangleSlots': ('_magazineEntangleSlots', 0xfffffe000b50c014),
        'slotEntangle': ('_slotEntangle', 0xfffffe000b50c5a0),
        'slotEntangleWithPlainText': ('_slotEntangleWithPlainText', 0xfffffe000b50c1e8),
        'slotInit': ('_slotInit', 0xfffffe000b50c2ec),
        'encryptData': ('_encryptData', 0xfffffe000b50d75c),
        'hashData': ('_hashData', 0xfffffe000b50c108),
        'encryptInit': ('_encryptInit', 0xfffffe000b50d5bc),
        'storageInit': ('_storageInit', 0xfffffe000b50d000),
        'storageRead': ('_storageRead', 0xfffffe000b50d1f0),
        'image4DeviceGetBootManifestHash': ('_image4DeviceGetBootManifestHash', 0xfffffe000b508580),
        'Image4_start': ('__ZN6Image45startEP9IOService', 0xfffffe000b4ff20c),
        'darwinGetPreviousStageDigest': ('_darwinGetPreviousStageDigest', 0xfffffe000b50163c),
        'start_cold_4': ('__ZN6Image45startEP9IOService.cold.4', 0xfffffe000b50e194),
        'darwinExpertGetChosen': ('_darwinExpertGetChosen', 0xfffffe000b501968),
    },
    KERNEL: {
        'IOBufferMemoryDescriptor_vtable': ('__ZTV24IOBufferMemoryDescriptor', 0xfffffe0007f28a38),
    },
    CRYPTO_FAMILY: {
        'IOAESAccelerator_vtable': ('__ZTV16IOAESAccelerator', 0xfffffe0008580948),
    },
}


class ContractError(ValueError):
    """The supplied image or expectation does not match the pinned contract."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load(cache, expected_sha256, expected_size, expected_entries, expected_symbols):
    """Read and verify the cache, entries and symbols.  Refuses on any mismatch."""
    path = str(cache) if isinstance(cache, (str, Path)) else '<memory>'
    if isinstance(cache, (str, Path)):
        try:
            data = Path(cache).read_bytes()
        except OSError as exc:
            raise ContractError(f'cannot read kernel cache {path}: {exc}') from exc
    else:
        data = bytes(cache)
    digest = _sha256(data)
    if len(data) != expected_size or digest != expected_sha256:
        detail = f'kernel cache SHA-256 mismatch: expected {expected_sha256}, got {digest}'
        if len(data) != expected_size:
            detail += f' (size mismatch: {len(data)} != {expected_size})'
        raise ContractError(detail)
    try:
        kc_module, _ = _load_dependencies()
        kc = kc_module.Image(data, 0)
    except Exception as exc:  # malformed / truncated Mach-O header, missing dependency
        raise ContractError(f'failed to parse kernel cache: {exc}') from exc
    if kc.base != KERNEL_BASE:
        raise ContractError(f'kernel cache base mismatch: expected {KERNEL_BASE:#x}, got {kc.base:#x}')
    images = {}
    for name, pinned in expected_entries.items():
        actual = kc.entries.get(name)
        if actual is None or tuple(actual) != tuple(pinned):
            raise ContractError(
                f'kext entry mismatch for {name}: expected va={pinned[0]:#x} off={pinned[1]:#x}, got {actual}')
        try:
            images[name] = kc_module.Image(data, pinned[1])
        except Exception as exc:
            raise ContractError(f'truncated or malformed Mach-O for {name}: {exc}') from exc
    validated = {}
    for entry_name, pins in expected_symbols.items():
        syms = images[entry_name].symbols()
        for friendly, (symbol, addr) in pins.items():
            names = syms.get(addr, [])
            if symbol not in names:
                raise ContractError(
                    f'symbol address mismatch for {entry_name}:{friendly}: expected {symbol} at {addr:#x}, '
                    f'found {names or "no symbol"}')
            validated[friendly] = {'address': addr, 'symbol': symbol, 'entry': entry_name}
    return {'path': path, 'data': data, 'digest': digest, 'kc': kc, 'images': images, 'pins': validated}


def _decode_target(ins) -> int | None:
    m = re.search(r'#(0x[0-9a-fA-F]+)', ins.op_str)
    return int(m.group(1), 16) if m else None


def _signed26(word: int) -> int:
    imm = word & 0x03ffffff
    return imm - (1 << 26) if imm & 0x02000000 else imm


def _symbols_sorted(syms):
    return sorted(syms)


class Function:
    """Linear disassembly of exactly one pinned function extent."""

    def __init__(self, im, syms, start, md):
        addrs = sorted(syms)
        if start not in syms:
            raise ContractError(f'function start {start:#x} is not a symbol')
        self.start = start
        self.end = next((a for a in addrs if a > start), start)
        self.im = im
        self.syms = syms
        self.code = im.read(start, self.end - start)
        self.insns = list(md.disasm(self.code, start))
        self.by_addr = {i.address: i for i in self.insns}

    def ins(self, addr):
        return self.by_addr.get(addr)

    def check(self, addr, mnemonic, op_fragment=None) -> bool:
        ins = self.ins(addr)
        if ins is None or ins.mnemonic != mnemonic:
            return False
        return op_fragment is None or op_fragment in ins.op_str

    def summary(self):
        return {'start': hex(self.start), 'end': hex(self.end), 'size': self.end - self.start,
                'instructions': len(self.insns),
                'fully_decoded': bool(self.insns) and self.insns[-1].address + self.insns[-1].size == self.end}


def _read_cstring(im, addr):
    if addr is None:
        return 'unknown'
    try:
        s = im.cstring(addr)
        if s:
            return s
    except Exception:
        pass
    try:
        raw = im.read(addr, 256).split(b'\0', 1)[0]
        if raw and all(32 <= b < 127 or b in (9, 10) for b in raw):
            return raw.decode('ascii')
    except Exception:
        pass
    return 'unknown'


def _string_arg_before(insns, index, reg='x0', window=8):
    """Resolve adrp/add (or adrp/ldr literal) loading a cstring into *reg* before call *index*."""
    for j in range(index - 1, max(-1, index - 1 - window), -1):
        ins = insns[j]
        m = re.fullmatch(rf'{reg}, {reg}, #(0x[0-9a-fA-F]+)', ins.op_str)
        if ins.mnemonic == 'add' and m:
            off = int(m.group(1), 16)
            for k in range(j - 1, max(-1, j - 4), -1):
                prev = insns[k]
                if prev.mnemonic == 'adrp' and prev.op_str.startswith(reg + ', #'):
                    base = int(prev.op_str.split('#')[1], 16)
                    return base + off, prev.address, ins.address
    return None, None, None


def _stack_store(ins):
    """Return (offset, size) for a store based on sp, else None."""
    if not ins.mnemonic.startswith('st'):
        return None
    m = re.search(r'\[sp(?:, #(0x[0-9a-fA-F]+))?\]', ins.op_str)
    if not m:
        return None
    off = int(m.group(1), 16) if m.group(1) else 0
    prefix = ins.op_str[:m.start()].rstrip().rstrip(',')
    regs = [r.strip() for r in prefix.split(',') if r.strip()]
    if not regs:
        return off, 0
    size = 0
    for r in regs:
        if r.startswith('q') or r.startswith('v'):
            size += 16
        elif r.startswith('d'):
            size += 8
        elif r.startswith('w') or r.startswith('s'):
            if ins.mnemonic.endswith('b'):
                size += 1
            elif ins.mnemonic.endswith('h'):
                size += 2
            else:
                size += 4
        else:
            if ins.mnemonic.endswith('b'):
                size += 1
            elif ins.mnemonic.endswith('h'):
                size += 2
            else:
                size += 8
    return off, size


class Resolver:
    """Resolve direct calls, __auth_stubs and vtable method slots for the pinned cache."""

    def __init__(self, ctx, md):
        self.ctx = ctx
        self.md = md
        self.kc = ctx['kc']
        self._fixups = None
        self._names = {}
        for name, im in ctx['images'].items():
            self._names[name] = im.symbols()

    @property
    def fixups(self):
        if self._fixups is None:
            self._fixups = self.kc.fixups()
        return self._fixups

    def name_exact(self, entry, addr):
        return self._names[entry].get(addr)

    def name_nearest(self, entry, addr, max_delta=0x300):
        syms = self._names[entry]
        best = None
        for a in syms:
            if a <= addr and (best is None or a > best):
                best = a
        if best is None or addr - best > max_delta:
            return None
        return syms[best][0] + (f'+{addr - best:#x}' if addr != best else '')

    def stub(self, entry, stub_addr):
        im = self.ctx['images'][entry]
        try:
            ins = list(self.md.disasm(im.read(stub_addr, 16), stub_addr))
        except Exception:
            return None
        if len(ins) < 2 or ins[0].mnemonic != 'adrp' or ins[1].mnemonic != 'add':
            return None
        try:
            base = int(ins[0].op_str.split('#')[1], 16)
            off = int(ins[1].op_str.split('#')[1], 16)
        except Exception:
            return None
        slot = base + off
        if slot not in self.fixups:
            return None
        target = self.fixups[slot][0]
        name = self.name_exact(KERNEL, target)
        return {'slot': hex(slot), 'target': hex(target), 'symbol': name[0] if name else 'unknown'}

    def call_target(self, entry, target_addr):
        """Return (symbol, via, extra) for a BL target inside *entry*."""
        names = self.name_exact(entry, target_addr)
        if names:
            return names[0], 'direct', {}
        stub = self.stub(entry, target_addr)
        if stub:
            return stub['symbol'], 'stub', stub
        return 'unknown', 'unknown', {'target': hex(target_addr)}

    def bl_calls(self, entry, fn):
        out = []
        for ins in fn.insns:
            if ins.mnemonic == 'bl':
                target = _decode_target(ins)
                if target is None:
                    out.append({'address': hex(ins.address), 'target': 'unknown', 'symbol': 'unknown', 'via': 'unknown'})
                    continue
                symbol, via, extra = self.call_target(entry, target)
                rec = {'address': hex(ins.address), 'target': hex(target), 'symbol': symbol, 'via': via}
                if via == 'stub':
                    rec.update({'stub': hex(target), 'slot': extra.get('slot'), 'kernel_target': extra.get('target')})
                elif via == 'direct':
                    rec['stub'] = None
                out.append(rec)
        return out

    def vtable_method(self, entry, vtable_symbol, slot_offset):
        syms = self._names[entry]
        vt = next((a for a, ns in syms.items() if vtable_symbol in ns), None)
        if vt is None:
            return {'slot_offset': hex(slot_offset), 'resolved_symbol': 'unknown', 'vtable_symbol': vtable_symbol}
        addr = vt + 0x10 + slot_offset
        target = None
        if addr in self.fixups:
            target = self.fixups[addr][0]
        else:
            raw = struct.unpack('<Q', self.ctx['images'][entry].read(addr, 8))[0]
            if raw >> 62 & 1:
                return {'slot_offset': hex(slot_offset), 'resolved_symbol': 'unknown', 'vtable_symbol': vtable_symbol}
            target = KERNEL_BASE + (raw & 0x3fffffff)
        name = self.name_nearest(entry, target)
        return {'slot_offset': hex(slot_offset), 'vtable_symbol': vtable_symbol, 'vtable': hex(vt),
                'slot_address': hex(addr), 'target': hex(target), 'resolved_symbol': name or 'unknown'}


def _indirect_dispatches(entry, fn, resolver):
    """Every blraa/blraa site with the nearest preceding `mov x17, #imm` slot."""
    out = []
    for idx, ins in enumerate(fn.insns):
        if ins.mnemonic != 'blraa':
            continue
        slot = None
        for j in range(idx - 1, max(-1, idx - 10), -1):
            prev = fn.insns[j]
            m = re.fullmatch(r'x17, #(0x[0-9a-fA-F]+)', prev.op_str)
            if prev.mnemonic == 'mov' and m:
                slot = int(m.group(1), 16)
                break
        rec = {'call_site': hex(ins.address), 'operands': ins.op_str, 'vtable_offset': ('unknown' if slot is None else hex(slot))}
        if slot is not None:
            if slot == 0x890:
                rec['resolution'] = resolver.vtable_method(CRYPTO_FAMILY, '__ZTV16IOAESAccelerator', slot)
            else:
                rec['resolution'] = resolver.vtable_method(KERNEL, '__ZTV24IOBufferMemoryDescriptor', slot)
        else:
            rec['resolution'] = {'resolved_symbol': 'unknown'}
        out.append(rec)
    return out


def _panic_sites(entry, fn, resolver, panic_symbol_names=('_panic', '__ZL11__panic_npxPKcz')):
    """Direct panic calls, plus direct cold-tail calls whose cold body panics."""
    out = []

    def scan_body(body, via_cold=None):
        for idx, ins in enumerate(body.insns):
            if ins.mnemonic != 'bl':
                continue
            target = _decode_target(ins)
            if target is None:
                continue
            symbol, via, _extra = resolver.call_target(entry, target)
            if symbol in panic_symbol_names:
                addr, adrp_addr, add_addr = _string_arg_before(body.insns, idx, 'x0')
                rec = {
                    'panic_call': hex(ins.address),
                    'panic_symbol': symbol,
                    'format_string_address': hex(addr) if addr else 'unknown',
                    'format_string': _read_cstring(resolver.ctx['images'][entry], addr),
                }
                if via_cold:
                    rec['via_cold_function'] = via_cold
                out.append(rec)

    scan_body(fn)
    for idx, ins in enumerate(fn.insns):
        if ins.mnemonic != 'bl':
            continue
        target = _decode_target(ins)
        if target is None:
            continue
        names = resolver.name_exact(entry, target)
        if names and '.cold.' in names[0]:
            try:
                cold = Function(resolver.ctx['images'][entry], resolver._names[entry], target, resolver.md)
            except Exception:
                continue
            scan_body(cold, via_cold=names[0])
    return out


def _error_immediates(insns):
    """Return {hexcode: [addresses]} for literal or mov/movk pair evidence of IOKit error codes."""
    result = {}
    for code in (0xe00002c7, 0xe00002c2):
        hits = []
        for ins in insns:
            if ins.mnemonic in ('mov', 'movz', 'orr') and f'#{code:#x}' in ins.op_str:
                hits.append(hex(ins.address))
        if not hits:
            lo, hi = code & 0xffff, code >> 16
            for i, ins in enumerate(insns):
                if ins.mnemonic in ('movz', 'mov') and f'#{lo:#x}' in ins.op_str:
                    reg = ins.op_str.split(',')[0].strip()
                    if reg.startswith(('w', 'x')):
                        for j in range(i + 1, min(len(insns), i + 6)):
                            nxt = insns[j]
                            if nxt.mnemonic == 'movk' and nxt.op_str.startswith(reg + ',') and \
                                    f'#{hi:#x}' in nxt.op_str and 'lsl #16' in nxt.op_str:
                                hits.append(hex(ins.address))
                                break
        result[hex(code)] = hits
    return result


def _analyze_entangle(entry, ctx, md, resolver, pins):
    im = ctx['images'][entry]
    syms = resolver._names[entry]
    start = pins['darwin_el2_entangle_nonce']['address']
    fn = Function(im, syms, start, md)
    unknowns = []

    def checked(addr, meaning, mnemonic, fragment=None):
        ok = fn.check(addr, mnemonic, fragment)
        if not ok:
            unknowns.append(f'entangle instruction at {addr:#x} expected {mnemonic} {fragment!r} not found')
        ins = fn.ins(addr)
        return {'address': hex(addr), 'mnemonic': ins.mnemonic if ok else 'unknown',
                'operands': ins.op_str if ok else 'unknown', 'meaning': meaning if ok else 'unknown',
                'status': 'verified' if ok else 'unknown'}

    # key descriptor construction (stack layout: bits at +0, bytes at +4, selector at +36)
    key_checks = [
        checked(start + 0x4c, 'zero key selector slot (stack key+36)', 'stur', 'xzr, [sp, #0x60]'),
        checked(start + 0x50, 'zero key material (stack key+4..+35)', 'movi', 'v0.2d'),
        checked(start + 0x54, 'zero key material (stack key+4..+35)', 'stp', 'q0, q0, [sp, #0x40]'),
        checked(start + 0x58, 'IOAESKeyData.bits = 128', 'mov', 'w8, #0x80'),
        checked(start + 0x5c, 'store bits to stack key+0', 'str', 'w8, [sp, #0x3c]'),
        checked(start + 0x60, 'IOAESKeyData.selector = 0x8a4 (2212)', 'mov', 'w8, #0x8a4'),
        checked(start + 0x64, 'store selector to stack key+36', 'str', 'w8, [sp, #0x60]'),
        checked(start + 0x68, 'zero 16-byte IV buffer at sp+0x28', 'stp', 'xzr, xzr, [sp, #0x28]'),
    ]
    bits_ok = fn.check(start + 0x58, 'mov', '#0x80') and fn.check(start + 0x5c, 'str', '[sp, #0x3c]')
    sel_ok = fn.check(start + 0x60, 'mov', '#0x8a4') and fn.check(start + 0x64, 'str', '[sp, #0x60]')
    nce_ok = fn.check(start + 0x50, 'movi') and fn.check(start + 0x54, 'stp', 'q0, q0, [sp, #0x40]') \
        and fn.check(start + 0x4c, 'stur', 'xzr, [sp, #0x60]')
    iv_init_ok = fn.check(start + 0x68, 'stp', 'xzr, xzr, [sp, #0x28]')

    # call site and argument setup
    call_addr = start + 0x2f8          # blraa x8, x16 -> IOAESAccelerator::performAES(IOMemoryDescriptor ...)
    ret_addr = call_addr + 4            # observed pair: ENTANGLE+0x2fc
    dispatch_ok = (fn.check(call_addr, 'blraa', 'x8, x16') and
                   fn.check(start + 0x2c0, 'mov', 'x17, #0x890') and
                   fn.check(start + 0x2c4, 'add', 'x16, x16, x17'))
    arg_specs = [
        ('x0', start + 0x2dc, 'mov', 'x0, x21', 'crypto accelerator service object (this)'),
        ('x1', start + 0x2e0, 'mov', 'x1, x23', 'input IOMemoryDescriptor (source, plaintext nonce buffer)'),
        ('x2', start + 0x2e4, 'mov', 'x2, x24', 'output IOMemoryDescriptor (ciphertext destination)'),
        ('x3', start + 0x2e8, 'mov', 'x3, x22', 'nonce length in bytes (input nonce +0x10)'),
        ('x4', start + 0x2d0, 'add', 'x4, sp, #0x28', 'IOAESIV* pointer to stack IV buffer'),
        ('w5', start + 0x2ec, 'mov', 'w5, #0', 'IOAESOperation operation = 0'),
        ('x6', start + 0x2d4, 'add', 'x6, sp, #0x3c', 'IOAESKeyData* pointer to stack key descriptor'),
        ('x7', start + 0x2f0, 'mov', 'x7, #0', 'inputOffset = 0'),
    ]
    args = {}
    for reg, addr, mnem, frag, meaning in arg_specs:
        ok = fn.check(addr, mnem, frag)
        if not ok:
            unknowns.append(f'entangle argument {reg} setup at {addr:#x} not matched')
        rec = {'setup_address': hex(addr), 'instruction': f'{mnem} {frag}' if ok else 'unknown',
               'value': 'unknown', 'meaning': meaning if ok else 'unknown'}
        if ok:
            if reg == 'x0':
                rec['value'] = 'crypto accelerator service object'
            elif reg == 'x1':
                rec['value'] = 'input descriptor (source)'
            elif reg == 'x2':
                rec['value'] = 'output descriptor (output)'
            elif reg == 'x3':
                rec['value'] = 'runtime nonce length (loaded from [input_nonce+0x10] at %#x)' % (start + 0x48)
            elif reg == 'x4':
                rec['value'] = 'sp+0x28 (16-byte stack IV buffer)'
            elif reg == 'w5':
                rec['value'] = 0
            elif reg == 'x6':
                rec['value'] = 'sp+0x3c (IOAESKeyData on stack)'
            elif reg == 'x7':
                rec['value'] = 0
        args[reg] = rec

    # register provenance for the callee-saved sources
    provenance = {}
    provenance['x21'] = ('result of OSMetaClassBase::safeMetaCast (stub at 0xfffffe00095923ec) on the '
                         'IOService::waitForMatchingService("IOAESAccelerator") object; mov x21, x0 at '
                         f'{start + 0x110:#x}') if fn.check(start + 0x110, 'mov', 'x21, x0') else 'unknown'
    if not fn.check(start + 0x110, 'mov', 'x21, x0'):
        unknowns.append('entangle crypto accelerator registration provenance (x21) unknown')
    provenance['x23'] = ('first IOBufferMemoryDescriptor from IOBufferMemoryDescriptor::withCapacity at '
                         f'{start + 0x1ec:#x}; mov x23, x0 at {start + 0x1f4:#x}; filled by memcpy from the input '
                         f'nonce at {start + 0x224:#x}') if (
        fn.check(start + 0x1ec, 'bl') and fn.check(start + 0x1f4, 'mov', 'x23, x0') and
        fn.check(start + 0x224, 'bl')) else 'unknown'
    provenance['x24'] = ('second IOBufferMemoryDescriptor from IOBufferMemoryDescriptor::withCapacity at '
                         f'{start + 0x278:#x}; mov x24, x0 at {start + 0x280:#x}') if (
        fn.check(start + 0x278, 'bl') and fn.check(start + 0x280, 'mov', 'x24, x0')) else 'unknown'
    provenance['x22'] = ('input nonce length: ldr x22, [x3, #0x10] at '
                         f'{start + 0x48:#x} (x3 is the input nonce pointer, saved at {start + 0x28:#x})') if (
        fn.check(start + 0x48, 'ldr', 'x22, [x3, #0x10]') and fn.check(start + 0x28, 'mov', 'x24, x3')) else 'unknown'
    for reg in ('x23', 'x24', 'x22'):
        if provenance[reg] == 'unknown':
            unknowns.append(f'entangle argument source {reg} unknown')

    # stack argument stores before call
    stack_args = {'outputOffset': 'unknown', 'completion': 'unknown', 'refcon': 'unknown'}
    ok_stp = fn.check(start + 0x2cc, 'stp', 'xzr, xzr, [sp]') and fn.check(start + 0x2d8, 'str', 'xzr, [sp, #0x10]')
    if ok_stp:
        stack_args = {'outputOffset': 0, 'completion': 'NULL', 'refcon': 'NULL',
                      'evidence': [hex(start + 0x2cc), hex(start + 0x2d8)]}
    else:
        unknowns.append('entangle stack arguments (outputOffset/completion/refcon) unknown')

    # writes into key material / IV regions after their initialization
    key_writes, iv_writes = [], []
    for ins in fn.insns:
        if ins.address <= start + 0x68 or ins.address >= call_addr:
            continue
        store = _stack_store(ins)
        if not store:
            continue
        off, size = store
        if off < 0x60 and off + size > 0x40:
            key_writes.append({'address': hex(ins.address), 'offset': hex(off), 'size': size})
        if off < 0x38 and off + size > 0x28:
            iv_writes.append({'address': hex(ins.address), 'offset': hex(off), 'size': size})
    key_zero = nce_ok and not key_writes
    iv_zero = iv_init_ok and not iv_writes
    if key_writes:
        unknowns.append('key material stack region has unexpected writes before call')
    if iv_writes:
        unknowns.append('IV stack region has unexpected writes before call')

    # post-call nonzero check and target
    post_ok = fn.check(ret_addr, 'cbnz', 'w0, #0xfffffe0009592714')
    failure_block = _decode_target(fn.ins(ret_addr)) if post_ok else None
    failure_panic_call = None
    if failure_block is not None:
        for i in fn.insns:
            if i.address >= failure_block and i.mnemonic == 'bl' and \
                    resolver.call_target(entry, _decode_target(i))[0] == pins['panic_npx']['symbol']:
                failure_panic_call = i.address
                break
    post = {'call_return_address': hex(ret_addr), 'instruction': 'cbnz w0, #0xfffffe0009592714' if post_ok else 'unknown',
            'comparison': 'nonzero w0 (low 32 bits of IOReturn) -> panic; zero -> continue' if post_ok else 'unknown',
            'failure_block': hex(failure_block) if failure_block is not None else 'unknown',
            'failure_panic_call': hex(failure_panic_call) if failure_panic_call else 'unknown',
            'specific_error_immediates_compared': []}
    if not post_ok:
        unknowns.append('post-performAES return-value check unknown')

    panic_sites = _panic_sites(entry, fn, resolver)
    if not panic_sites:
        unknowns.append('entangle panic sites unknown')

    # error status values assigned to w19 (returned in x0)
    status_assigns = []
    for ins in fn.insns:
        if ins.mnemonic == 'mov' and re.fullmatch(r'w19, #0x[0-9a-fA-F]+', ins.op_str):
            status_assigns.append({'address': hex(ins.address), 'value': int(ins.op_str.split('#')[1], 16)})
    return_addr_ok = fn.check(start + 0x1c0, 'mov', 'x0, x19')

    key_insns = key_checks + [
        checked(start + 0x48, 'input nonce length load', 'ldr', 'x22, [x3, #0x10]'),
        checked(start + 0x70, 'read EL2 "entangle-nonce" gate byte from state+0x10e', 'ldrb', 'w25, [x8, #0x10e]'),
        checked(start + 0x114, 'nonce length must be a multiple of 16', 'tst', 'x22, #0xf'),
        checked(start + 0x2c0, 'performAES vtable slot +0x890', 'mov', 'x17, #0x890'),
        checked(start + 0x2d0, 'x4 = &stack IV', 'add', 'x4, sp, #0x28'),
        checked(start + 0x2d4, 'x6 = &stack key descriptor', 'add', 'x6, sp, #0x3c'),
        checked(start + 0x2dc, 'x0 = crypto service', 'mov', 'x0, x21'),
        checked(start + 0x2e0, 'x1 = input descriptor', 'mov', 'x1, x23'),
        checked(start + 0x2e4, 'x2 = output descriptor', 'mov', 'x2, x24'),
        checked(start + 0x2e8, 'x3 = nonce length', 'mov', 'x3, x22'),
        checked(start + 0x2ec, 'w5 = op 0', 'mov', 'w5, #0'),
        checked(start + 0x2f0, 'x7 = inputOffset 0', 'mov', 'x7, #0'),
        checked(start + 0x2f8, 'call IOAESAccelerator::performAES(IOMemoryDescriptor overload)', 'blraa', 'x8, x16'),
        checked(ret_addr, 'panic if performAES returns nonzero', 'cbnz', 'w0, #0xfffffe0009592714'),
    ]

    aes_dispatch_ok = dispatch_ok
    aes_method = resolver.vtable_method(CRYPTO_FAMILY, '__ZTV16IOAESAccelerator', 0x890) if dispatch_ok else {
        'resolved_symbol': 'unknown'}

    result = {
        'symbol': pins['darwin_el2_entangle_nonce']['symbol'],
        'start': hex(start), 'end': hex(fn.end), 'size': fn.end - start,
        'instructions': len(fn.insns), 'fully_decoded': fn.summary()['fully_decoded'],
        'key_instructions': key_insns,
        'bl_calls': resolver.bl_calls(entry, fn),
        'indirect_dispatches': _indirect_dispatches(entry, fn, resolver),
        'key': {
            'descriptor_stack_offset': '0x3c' if (bits_ok or sel_ok) else 'unknown',
            'bits': 128 if bits_ok else 'unknown',
            'bits_immediate': '0x80' if bits_ok else 'unknown',
            'bits_offset': 0 if bits_ok else 'unknown',
            'selector': 0x8a4 if sel_ok else 'unknown',
            'selector_decimal': 2212 if sel_ok else 'unknown',
            'selector_offset': 36 if sel_ok else 'unknown',
            'selector_setup_address': hex(start + 0x60),
            'key_bytes_stack_range': 'sp+0x40..sp+0x5f',
            'key_bytes_initial_value': 'zero' if key_zero else 'unknown',
            'key_material_source': 'unknown (kext only supplies zero bytes and selector 0x8a4; the AES service must resolve the selector)',
            'stack_writes_to_key_bytes_before_call': key_writes,
        },
        'operation': {'value': 0 if fn.check(start + 0x2ec, 'mov', 'w5, #0') else 'unknown',
                      'setup_address': hex(start + 0x2ec),
                      'meaning': 'IOAESEncrypt (IOAESOperation enum value 0 per OriginalAESABI.h)'},
        'iv': {
            'present': bool(iv_init_ok and fn.check(start + 0x2d0, 'add', 'x4, sp, #0x28')),
            'argument_register': 'x4',
            'pointer_setup_address': hex(start + 0x2d0),
            'stack_offset': '0x28',
            'initialization_address': hex(start + 0x68),
            'initial_value': '16 zero bytes' if iv_zero else 'unknown',
            'stack_writes_before_call': iv_writes,
            'derived_from_input_nonce': False if (iv_zero and fn.check(start + 0x68, 'stp', 'xzr, xzr, [sp, #0x28]')) else 'unknown',
            'runtime_mutation_by_provider': 'unknown',
        },
        'perform_aes_call': {
            'call_site': hex(call_addr),
            'return_address': hex(ret_addr),
            'return_address_offset_from_entangle': hex(ret_addr - start),
            'instruction': 'blraa x8, x16' if fn.check(call_addr, 'blraa', 'x8, x16') else 'unknown',
            'vtable_dispatch_offset': '0x890',
            'resolved_method': aes_method,
            'args': args,
            'register_provenance': provenance,
            'stack_args': stack_args,
            'note': 'x0..x7 follow AAPCS64: x0=this, x1=input IOMemoryDescriptor, x2=output IOMemoryDescriptor, '
                    'x3=bytes, x4=IOAESIV*, w5=IOAESOperation, x6=IOAESKeyData*, x7=inputOffset; stack holds '
                    'outputOffset([sp]), completion([sp+8]), refcon([sp+16]).',
        },
        'post_call_error_check': post,
        'post_call_sites': {
            'perform_aes_return': hex(ret_addr),
            'perform_aes_failure_branch': hex(ret_addr) if post_ok else 'unknown',
            'perform_aes_failure_panic_block': hex(failure_block) if failure_block is not None else 'unknown',
            'perform_aes_failure_panic_call': hex(failure_panic_call) if failure_panic_call else 'unknown',
            'note': 'ENTANGLE+0x2fc is the instruction after blraa (the cbnz). The AES-failure branch targets '
                    '0xfffffe0009592714, which calls __panic_npx at 0xfffffe0009592724 with '
                    '"panic: encryption failed: 0x%%lx". ENTANGLE+0x444 is the instruction after that tail call, i.e. '
                    'the return address __panic_npx sees as LR and stores in [x29+8]; it is the function end, not an '
                    'independent call site.',
        },
        'error_status_values_assigned_to_w19': status_assigns,
        'return_value_register_check': {'address': hex(start + 0x1c0),
                                        'instruction': 'mov x0, x19' if return_addr_ok else 'unknown'},
        'error_code_immediates': _error_immediates(fn.insns),
        'error_code_comparisons': {'0xe00002c7': [], '0xe00002c2': [], 'zero': [hex(ret_addr)]},
        'error_code_immediates_note': 'Generated immediates found in entangle: '
                                      + str({k: v for k, v in _error_immediates(fn.insns).items() if v})
                                      + '. Entangle does not compare w0 against 0xe00002c7/0xe00002c2; it only tests '
                                        'w0==0 vs nonzero.',
        'panic_sites': panic_sites,
        'nonce_slot_absent_or_gate': {
            'gate_byte': 'state+0x10e (read from /chosen "entangle-nonce" bool in _darwin_el2_boot)',
            'gate_read_address': hex(start + 0x70),
            'gate_test_address': hex(start + 0xc8),
            'behaviour': 'without a matching nonce slot and with gate bit clear, _nonce_init_copy(out, in) returns 0 '
                         'without calling AES (0xfffffe00095923a8..0xfffffe00095923bc)',
        },
        'unknowns': unknowns,
    }
    return result, fn


def _analyze_query_nonce(entry, ctx, md, resolver, pins):
    im = ctx['images'][entry]
    syms = resolver._names[entry]
    start = pins['darwin_el2_query_nonce']['address']
    fn = Function(im, syms, start, md)
    text = ' ; '.join(f'{i.mnemonic} {i.op_str}' for i in fn.insns)
    sel_imms = [hex(i.address) for i in fn.insns if '#0x8a4' in i.op_str or '#0x80' in i.op_str and i.mnemonic == 'mov']
    indirect = _indirect_dispatches(entry, fn, resolver)
    has_blraa = any(i.mnemonic == 'blraa' for i in fn.insns)
    return {
        'symbol': pins['darwin_el2_query_nonce']['symbol'],
        'start': hex(start), 'end': hex(fn.end), 'size': fn.end - start,
        'instructions': len(fn.insns), 'fully_decoded': fn.summary()['fully_decoded'],
        'bl_calls': resolver.bl_calls(entry, fn),
        'selector_0x8a4_immediate_addresses': sel_imms,
        'uses_selector_0x8a4': bool(sel_imms),
        'contains_blraa': has_blraa,
        'indirect_dispatches': indirect,
        'uses_perform_aes_or_is_key_supported': False if not has_blraa else 'unknown',
        'uses_same_selector_as_entangle': bool(sel_imms),
        'note': 'query_nonce reads an existing nonce slot from the magazine; it contains no AES dispatch and no 0x8a4 immediate.',
    }


def _extract_panic_from_cold(entry, resolver, cold_start, md):
    im = resolver.ctx['images'][entry]
    try:
        cold = Function(im, resolver._names[entry], cold_start, md)
    except Exception:
        return None
    for idx, ins in enumerate(cold.insns):
        if ins.mnemonic != 'bl':
            continue
        target = _decode_target(ins)
        if target is None:
            continue
        sym, _via, _e = resolver.call_target(entry, target)
        if sym in ('_panic', '__ZL11__panic_npxPKcz') or 'panic' in sym:
            addr, _, _ = _string_arg_before(cold.insns, idx, 'x0')
            return {'cold_start': hex(cold_start), 'panic_call': hex(ins.address), 'panic_symbol': sym,
                    'format_string_address': hex(addr) if addr else 'unknown',
                    'format_string': _read_cstring(im, addr)}
    return None


def _analyze_magazine_chain(ctx, md, resolver, pins):
    entry = IMAGE4
    ims = ctx['images'][entry]
    syms = resolver._names[entry]

    def fn_of(friendly):
        return Function(ims, syms, pins[friendly]['address'], md)

    f_mag = fn_of('magazineEntangleSlots')
    f_slot = fn_of('slotEntangle')
    f_plain = fn_of('slotEntangleWithPlainText')
    f_enc = fn_of('encryptData')
    f_start = fn_of('Image4_start')

    def call_sites(fn, target_name):
        tgt = pins[target_name]['address']
        hits = []
        for ins in fn.insns:
            if ins.mnemonic == 'bl' and _decode_target(ins) == tgt:
                hits.append(hex(ins.address))
        return hits

    links = []
    for a, b in (('magazineEntangleSlots', 'slotEntangle'),
                 ('slotEntangle', 'slotEntangleWithPlainText'),
                 ('slotEntangleWithPlainText', 'encryptData')):
        sites = call_sites(fn_of(a), b)
        links.append({'from': a, 'to': b, 'call_sites': sites if sites else 'unknown'})

    encrypt_bits_ok = f_enc.check(pins['encryptData']['address'] + 0x48, 'mov', '#0x80') and \
        f_enc.check(pins['encryptData']['address'] + 0x4c, 'str', 'w8, [sp, #0x1c]')
    encrypt_sel_ok = f_enc.check(pins['encryptData']['address'] + 0x50, 'mov', '#0x8a4') and \
        f_enc.check(pins['encryptData']['address'] + 0x54, 'str', 'w8, [sp, #0x40]')
    enc_start = pins['encryptData']['address']
    enc_call = enc_start + 0x1b0  # blraa x8, x16
    encrypt_dispatch = _indirect_dispatches(entry, f_enc, resolver)
    enc_aes = next((d for d in encrypt_dispatch if d['call_site'] == hex(enc_call)), None)
    enc_cold_sites = []
    for ins in f_enc.insns:
        if ins.mnemonic != 'bl':
            continue
        tgt = _decode_target(ins)
        names = resolver.name_exact(entry, tgt) if tgt is not None else None
        if names and '.cold.' in names[0]:
            p = _extract_panic_from_cold(entry, resolver, tgt, md)
            if p:
                p['cold_call_site'] = hex(ins.address)
                enc_cold_sites.append(p)
    enc_aes_fail = None
    cn = f_enc.ins(enc_start + 0x1b4)
    if cn is not None and cn.mnemonic == 'cbnz':
        dest = _decode_target(cn)
        if dest is not None:
            for ins in f_enc.insns:
                if ins.address == dest and ins.mnemonic == 'bl':
                    tgt = _decode_target(ins)
                    names = resolver.name_exact(entry, tgt) if tgt is not None else None
                    if names:
                        p = _extract_panic_from_cold(entry, resolver, tgt, md)
                        enc_aes_fail = {'cbnz_site': hex(cn.address), 'cold_call_site': hex(ins.address),
                                        'cold_symbol': names[0], 'panic': p}
    enc_unknowns = [] if enc_aes_fail else ['encryptData AES-failure cold panic path unknown']

    # error log strings in slotEntangleWithPlainText
    plain_start = pins['slotEntangleWithPlainText']['address']
    log_formats = []
    for ins in f_plain.insns:
        if ins.mnemonic == 'bl':
            target = _decode_target(ins)
            sym, _via, _e = resolver.call_target(entry, target)
            if sym == '_logArgs':
                addr, _, _ = _string_arg_before(f_plain.insns, f_plain.insns.index(ins), 'x1')
                log_formats.append({'call_site': hex(ins.address), 'format_string_address': hex(addr) if addr else 'unknown',
                                    'format_string': _read_cstring(ims, addr)})

    start_calls = []
    for ins in f_start.insns[:0x60]:
        if ins.mnemonic == 'bl':
            tgt = _decode_target(ins)
            names = resolver.name_exact(entry, tgt) if tgt is not None else None
            if names:
                start_calls.append({'call_site': hex(ins.address), 'symbol': names[0]})
    start_order = [c['symbol'] for c in start_calls]
    start_cold = None
    for ins in f_start.insns:
        if ins.mnemonic == 'bl':
            tgt = _decode_target(ins)
            names = resolver.name_exact(entry, tgt) if tgt is not None else None
            if names and names[0] == pins['start_cold_4']['symbol']:
                start_cold = {'call_site': hex(ins.address), 'cold': _extract_panic_from_cold(
                    entry, resolver, tgt, md)}

    return {
        'symbol': pins['magazineEntangleSlots']['symbol'],
        'start': hex(pins['magazineEntangleSlots']['address']),
        'end': hex(f_mag.end), 'size': f_mag.end - f_mag.start,
        'bl_calls': resolver.bl_calls(entry, f_mag),
        'slot_iteration': {
            'slot_count_load': '0xfffffe000b50c02c (ldr x8, [x0, #0x50])',
            'slot_array_load': '0xfffffe000b50c040 (ldr x8, [x19, #0x48])',
            'slot_stride': '0x78' if f_mag.check(0xfffffe000b50c098, 'add', 'x20, x20, #0x78') else 'unknown',
            'calls': 'slotEntangle(slot, NULL) -> if nonzero return that error',
        },
        'call_chain': ['magazineEntangleSlots', 'slotEntangle', 'slotEntangleWithPlainText', 'encryptData',
                       'IOAESAccelerator::performAES(IOMemoryDescriptor overload)'],
        'verified_links': links,
        'slotEntangle': {
            'start': hex(f_slot.start), 'end': hex(f_slot.end),
            'bl_calls': resolver.bl_calls(entry, f_slot),
            'plaintext_offset_in_slot': '0x1d' if f_slot.check(pins['slotEntangle']['address'] + 0x4c, 'ldur', 'q1, [x0, #0x1d]') else 'unknown',
            'plaintext_length': '0x10' if f_slot.check(pins['slotEntangle']['address'] + 0x54, 'mov', 'w8, #0x10') else 'unknown',
        },
        'slotEntangleWithPlainText': {
            'start': hex(f_plain.start), 'end': hex(f_plain.end),
            'bl_calls': resolver.bl_calls(entry, f_plain),
            'log_format_strings': log_formats,
        },
        'encryptData': {
            'start': hex(enc_start), 'end': hex(f_enc.end),
            'bl_calls': resolver.bl_calls(entry, f_enc),
            'key_bits': 128 if encrypt_bits_ok else 'unknown',
            'key_selector': '0x8a4' if encrypt_sel_ok else 'unknown',
            'key_descriptor_stack_offset': '0x1c',
            'key_selector_offset': 36 if encrypt_sel_ok else 'unknown',
            'crypto_service_global': '0xfffffe000cc7dfd0' if (
                f_enc.check(enc_start + 0x58, 'adrp', '#0xfffffe000cc7d000') and
                f_enc.check(enc_start + 0x5c, 'ldr', 'x8, [x23, #0xfd0]')) else 'unknown',
            'skips_aes_when_crypto_service_is_null': bool(f_enc.check(enc_start + 0x5c, 'ldr', 'x8, [x23, #0xfd0]') and
                                                        f_enc.check(enc_start + 0x60, 'cbz', 'x8, #0xfffffe000b50d7d8')),
            'iv': {'present': bool(f_enc.check(enc_start + 0x38, 'stp', 'xzr, xzr, [sp, #0x48]') and
                                   f_enc.check(enc_start + 0x190, 'add', 'x4, sp, #0x48')),
                   'stack_offset': '0x48', 'initial_value': '16 zero bytes',
                   'setup_address': hex(enc_start + 0x190)},
            'operation': {'value': 0 if f_enc.check(enc_start + 0x1a4, 'mov', 'w5, #0') else 'unknown',
                          'setup_address': hex(enc_start + 0x1a4)},
            'perform_aes_call': {'call_site': hex(enc_call),
                                 'instruction': 'blraa x8, x16' if f_enc.check(enc_call, 'blraa', 'x8, x16') else 'unknown',
                                 'vtable_dispatch_offset': '0x890',
                                 'resolved_method': enc_aes['resolution'] if enc_aes else {'resolved_symbol': 'unknown'}},
            'aes_failure_path': enc_aes_fail or 'unknown',
            'cold_panic_tails': enc_cold_sites if enc_cold_sites else 'unknown',
            'unknowns': enc_unknowns,
        },
        'encryptInit': _analyze_encrypt_init(ctx, md, resolver, pins),
        'caller_Image4_start': {
            'start': hex(f_start.start), 'end': hex(f_start.end),
            'call_order_head': start_order[:8],
            'sequence_encryptInit_storageInit_magazineInit_magazineInitSlots_magazineEntangleSlots':
                [pins[k]['symbol'] for k in ('encryptInit', 'storageInit', 'magazineInit', 'magazineInitSlots',
                                              'magazineEntangleSlots')] == start_order[:5],
            'on_entangle_error': start_cold,
        },
    }


def _analyze_encrypt_init(ctx, md, resolver, pins):
    entry = IMAGE4
    im = ctx['images'][entry]
    syms = resolver._names[entry]
    start = pins['encryptInit']['address']
    fn = Function(im, syms, start, md)
    calls = resolver.bl_calls(entry, fn)
    strings = {}
    for idx, ins in enumerate(fn.insns):
        m = re.fullmatch(r'(x[0-9]+), \1, #(0x[0-9a-fA-F]+)', ins.op_str)
        if ins.mnemonic == 'add' and m:
            reg = m.group(1)
            for k in range(idx - 1, max(-1, idx - 3), -1):
                prev = fn.insns[k]
                if prev.mnemonic == 'adrp' and prev.op_str.startswith(reg + ', #'):
                    base = int(prev.op_str.split('#')[1], 16)
                    strings[hex(base + int(m.group(2), 16))] = _read_cstring(im, base + int(m.group(2), 16))
    flag_always_true = (fn.check(start + 0x18, 'mov', 'w8, #1') and
                        fn.check(start + 0x1c, 'strb', 'w8, [sp, #0xf]') and
                        fn.check(start + 0x20, 'ldrb', 'w8, [sp, #0xf]') and
                        fn.check(start + 0x24, 'tbnz', 'w8, #0, #0xfffffe000b50d63c'))
    gate_skipped = flag_always_true and (fn.ins(start + 0x24) is not None and
                                         _decode_target(fn.ins(start + 0x24)) == start + 0x80)
    chosen_call = next((c for c in calls if c['symbol'] == pins['darwinExpertGetChosen']['symbol']), None)
    service_lookup = [c for c in calls if c['symbol'] in (
        '__ZN9IOService15serviceMatchingEPKcP12OSDictionary',
        '__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy')]
    safe_cast = next((c for c in calls if c['symbol'] == '__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass'), None)
    store_crypto = next((hex(i.address) for i in fn.insns
                         if i.mnemonic == 'str' and '[x8, #0xfd0]' in i.op_str), None)
    gid_value_branch = None
    for ins in fn.insns:
        if ins.mnemonic == 'cbz' and 'w8, #0xfffffe000b50d674' in ins.op_str:
            gid_value_branch = {'cbz_address': hex(ins.address),
                                'zero_target': '0xfffffe000b50d674 (log "platform does not enable slot encryption [GID]")',
                                'zero_means': 'chosen gid-aes-key == 0 -> no IOAESAccelerator lookup'}
    return {
        'symbol': pins['encryptInit']['symbol'],
        'start': hex(fn.start), 'end': hex(fn.end),
        'bl_calls': calls,
        'string_literals': strings,
        'hardcoded_entangle_flag_true': flag_always_true,
        'chosen_entangle_nonce_check_skipped': gate_skipped,
        'gid_aes_key_chosen_call': chosen_call,
        'gid_aes_key_zero_branch': gid_value_branch,
        'ioaes_accelerator_service_lookup_calls': service_lookup,
        'safe_meta_cast_call': safe_cast,
        'crypto_service_global_store': store_crypto,
        'prepared_driver_note': 'The pinned upstream SoftwareAES source (f0a7489) handles selector 0x8a4 for '
                                'op 0 / bits 128 by deriving a per-device software key in derivedDeviceKey from '
                                '/chosen/unique-chip-id (or the AKS hooks) and then running AES; the current '
                                'prepared copy keeps that complete upstream code unmodified. Older prepared '
                                'copies that stripped the identity hooks returned kIOReturnUnsupported '
                                '(0xe00002c7); Image4 does not query isKeySupported before calling. '
                                '(Source-level note only; actual request results must come from build/QEMU logs.)',
    }


def _analyze_boot_manifest(ctx, md, resolver, pins):
    entry = IMAGE4
    im = ctx['images'][entry]
    syms = resolver._names[entry]

    # image4DeviceGetBootManifestHash
    bm = Function(im, syms, pins['image4DeviceGetBootManifestHash']['address'], md)
    bm_calls = resolver.bl_calls(entry, bm)
    bm_rec = {
        'symbol': pins['image4DeviceGetBootManifestHash']['symbol'],
        'start': hex(bm.start), 'end': hex(bm.end),
        'bl_calls': bm_calls,
        'expert_slot_checked': '0x110' if bm.check(bm.start + 0x1c, 'ldr', 'x8, [x0, #0x110]') else 'unknown',
        'missing_slot_return': 8 if bm.check(bm.start + 0x58, 'mov', 'w0, #8') else 'unknown',
        'tail_call': {'address': hex(bm.start + 0x54), 'registers': 'w0=1, x1=x19 (output)',
                      'target': 'expert function pointer at [expert+0x110] (runtime-bound)'} if bm.check(bm.start + 0x54, 'braa', 'x16, x17') else 'unknown',
        'resolved_implementation': 'unknown',
    }

    # AppleImage4 thunks and property getter
    apple = APPLE_IMAGE4
    aim = ctx['images'][apple]
    asyms = resolver._names[apple]

    def afn(friendly):
        return Function(aim, asyms, pins[friendly]['address'], md)

    rs = afn('darwin_el2_read_storage')
    rs_tail = None
    for ins in rs.insns:
        if ins.mnemonic == 'b':
            tgt = _decode_target(ins)
            rs_tail = {'address': hex(ins.address), 'target': hex(tgt) if tgt else 'unknown',
                       'symbol': resolver.name_exact(apple, tgt)[0] if tgt and resolver.name_exact(apple, tgt) else 'unknown'}
    gm = afn('darwin_el2_get_magazine')
    ws = afn('darwin_el2_write_storage')
    ws_tail = None
    for ins in ws.insns:
        if ins.mnemonic == 'b':
            tgt = _decode_target(ins)
            ws_tail = {'address': hex(ins.address), 'target': hex(tgt) if tgt else 'unknown',
                       'symbol': resolver.name_exact(apple, tgt)[0] if tgt and resolver.name_exact(apple, tgt) else 'unknown'}

    qpd = afn('darwin_el2_query_property_digest')
    # locate the boot-manifest-hash string via the known cmp #0xa / adrp x1 / add x1 sequence
    bmh = {'property_name': 'unknown', 'property_name_address': 'unknown', 'property_id': 'unknown',
           'read_call_site': 'unknown'}
    insns = qpd.insns
    for idx, ins in enumerate(insns):
        if ins.mnemonic == 'cmp' and 'x8, #0xa' in ins.op_str:
            bmh['property_id'] = 10
        if ins.mnemonic == 'add' and re.fullmatch(r'x1, x1, #0x[0-9a-fA-F]+', ins.op_str):
            # preceding adrp x1
            for k in range(idx - 1, max(-1, idx - 3), -1):
                if insns[k].mnemonic == 'adrp' and insns[k].op_str.startswith('x1, #'):
                    base = int(insns[k].op_str.split('#')[1], 16)
                    addr = base + int(ins.op_str.split('#')[1], 16)
                    s = _read_cstring(aim, addr)
                    if s == 'boot-manifest-hash':
                        bmh.update(property_name=s, property_name_address=hex(addr),
                                   name_setup_addresses=[hex(insns[k].address), hex(ins.address)])
        if ins.mnemonic == 'bl':
            tgt = _decode_target(ins)
            names = resolver.name_exact(apple, tgt) if tgt is not None else None
            if names and names[0].startswith('__Z22darwin_read_iokit_'):
                bmh['read_call_site'] = hex(ins.address)
                bmh['read_symbol'] = names[0]

    # Image4's darwinGetPreviousStageDigest case 1 reads /chosen "boot-manifest-hash"
    prev = Function(im, syms, pins['darwinGetPreviousStageDigest']['address'], md)
    prev_hash = {'string_address': 'unknown', 'string': 'unknown', 'call_site': 'unknown', 'api': 'unknown'}
    for idx, ins in enumerate(prev.insns):
        if ins.mnemonic == 'add' and re.fullmatch(r'x0, x0, #0x[0-9a-fA-F]+', ins.op_str):
            for k in range(idx - 1, max(-1, idx - 3), -1):
                if prev.insns[k].mnemonic == 'adrp' and prev.insns[k].op_str.startswith('x0, #'):
                    base = int(prev.insns[k].op_str.split('#')[1], 16)
                    addr = base + int(ins.op_str.split('#')[1], 16)
                    s = _read_cstring(im, addr)
                    if s == 'boot-manifest-hash':
                        prev_hash.update(string_address=hex(addr), string=s,
                                         name_setup_addresses=[hex(prev.insns[k].address), hex(ins.address)])
        if ins.mnemonic == 'bl' and prev_hash['string'] == 'boot-manifest-hash' and prev_hash['call_site'] == 'unknown':
            tgt = _decode_target(ins)
            names = resolver.name_exact(entry, tgt) if tgt is not None else None
            if names and names[0] == pins['darwinExpertGetChosen']['symbol']:
                prev_hash['call_site'] = hex(ins.address)
                prev_hash['api'] = names[0]

    # magazineInit: storage key, calls to image4DeviceGetBootManifestHash, compare and write
    mag = Function(im, syms, pins['magazineInit']['address'], md)
    mag_calls = resolver.bl_calls(entry, mag)
    mag_rec = {'start': hex(mag.start), 'end': hex(mag.end), 'bl_calls': mag_calls}
    gbmh_sites = [c['address'] for c in mag_calls if c['symbol'] == pins['image4DeviceGetBootManifestHash']['symbol']]
    mag_rec['calls_image4DeviceGetBootManifestHash'] = gbmh_sites if gbmh_sites else 'unknown'
    mag_rec['compare_call'] = next((c['address'] for c in mag_calls if c['symbol'] == '_propertyMatchData'), 'unknown')
    mag_rec['storage_read_call'] = next((c['address'] for c in mag_calls if c['symbol'] == '_storageRead'), 'unknown')
    mag_rec['storage_write_call'] = next((c['address'] for c in mag_calls if c['symbol'] == '_storageWrite'), 'unknown')
    # storage key string loaded into x0 before storageRead
    mag_rec['magazine_storage_key'] = 'unknown'
    for idx, ins in enumerate(mag.insns):
        if ins.mnemonic == 'bl' and _decode_target(ins) == pins['storageRead']['address']:
            addr = None
            for j in range(idx - 1, max(-1, idx - 6), -1):
                if mag.insns[j].mnemonic == 'add' and 'x0, x0, #' in mag.insns[j].op_str:
                    for k in range(j - 1, max(-1, j - 3), -1):
                        if mag.insns[k].mnemonic == 'adrp' and mag.insns[k].op_str.startswith('x0, #'):
                            addr = int(mag.insns[k].op_str.split('#')[1], 16) + int(mag.insns[j].op_str.split('#')[1], 16)
            if addr:
                mag_rec['magazine_storage_key'] = _read_cstring(im, addr)

    # _darwin_el2_boot: "entangle-nonce" bool -> state+0x10e
    boot = afn('darwin_el2_boot')
    gate = {'property_name': 'unknown', 'read_call_site': 'unknown', 'store_call_site': 'unknown', 'state_offset': 0x10e}
    for idx, ins in enumerate(boot.insns):
        if ins.mnemonic == 'add' and 'x1, x1, #' in ins.op_str:
            for k in range(idx - 1, max(-1, idx - 3), -1):
                if boot.insns[k].mnemonic == 'adrp' and boot.insns[k].op_str.startswith('x1, #'):
                    addr = int(boot.insns[k].op_str.split('#')[1], 16) + int(ins.op_str.split('#')[1], 16)
                    if _read_cstring(aim, addr) == 'entangle-nonce':
                        gate['property_name'] = 'entangle-nonce'
                        gate['string_address'] = hex(addr)
                        gate['name_setup_addresses'] = [hex(boot.insns[k].address), hex(ins.address)]
        if ins.mnemonic == 'strb' and '[x25, #0x10e]' in ins.op_str:
            gate['store_call_site'] = hex(ins.address)

    return {
        'image4DeviceGetBootManifestHash': bm_rec,
        'darwin_el2_query_property_digest': {
            'symbol': pins['darwin_el2_query_property_digest']['symbol'],
            'start': hex(qpd.start), 'end': hex(qpd.end),
            'boot_manifest_hash_property': bmh,
        },
        'Image4_darwinGetPreviousStageDigest': {
            'start': hex(prev.start), 'end': hex(prev.end),
            'chosen_boot_manifest_hash_lookup': prev_hash,
        },
        'magazineInit': mag_rec,
        'darwin_el2_read_storage': {
            'start': hex(rs.start), 'end': hex(rs.end),
            'instructions': [{'address': hex(i.address), 'mnemonic': i.mnemonic, 'operands': i.op_str} for i in rs.insns],
            'tail_call': rs_tail,
        },
        'darwin_el2_get_magazine': {
            'start': hex(gm.start), 'end': hex(gm.end),
            'instructions': [{'address': hex(i.address), 'mnemonic': i.mnemonic, 'operands': i.op_str} for i in gm.insns],
        },
        'darwin_el2_write_storage': {
            'start': hex(ws.start), 'end': hex(ws.end),
            'instructions': [{'address': hex(i.address), 'mnemonic': i.mnemonic, 'operands': i.op_str} for i in ws.insns],
            'tail_call': ws_tail,
        },
        'darwin_el2_boot_entangle_gate': gate,
        'relationship_notes': [
            'Image4._magazineInit reads the NVRAM magazine key, calls _image4DeviceGetBootManifestHash, compares the '
            'returned digest with the magazine header via _propertyMatchData and rewrites the magazine via _storageWrite.',
            '_image4DeviceGetBootManifestHash checks [expert+0x110]; if NULL it returns 8 (unknown). Otherwise it '
            'tail-calls that function pointer with w0=1, x1=output. The concrete implementation behind the pointer is '
            'assigned at runtime and is therefore unknown statically.',
            'The pinned EL2 property-digest routine handles property id 0xa by reading the IORegistry property '
            '"boot-manifest-hash" through darwin_read_iokit_node. The same property name is also fetched by '
            'Image4._darwinGetPreviousStageDigest via _darwinExpertGetChosen.',
            '_darwin_el2_read_storage is a thunk to darwin_read_iokit_node; _darwin_el2_get_magazine returns [state+0x38]. '
            'Neither creates the manifest digest itself.',
        ],
    }


def analyze(cache=DEFAULT_CACHE, *, expected_sha256=CACHE_SHA256, expected_size=CACHE_SIZE,
            expected_entries=ENTRIES, expected_symbols=PINS):
    ctx = _load(cache, expected_sha256, expected_size, expected_entries, expected_symbols)
    _, Cs = _load_dependencies()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    resolver = Resolver(ctx, md)
    pins = ctx['pins']
    unknowns = []

    entangle, f_entangle = _analyze_entangle(APPLE_IMAGE4, ctx, md, resolver, pins)
    unknowns.extend(entangle.pop('unknowns'))

    # error immediates across the whole __text of both Image4 kexts
    kext_text_scan = {}
    for entry_name, label in ((APPLE_IMAGE4, 'com.apple.security.AppleImage4'), (IMAGE4, 'com.apple.security.Image4')):
        im = ctx['images'][entry_name]
        text_secs = [s for s in im.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text']
        found = {'0xe00002c7': [], '0xe00002c2': []}
        for sec in text_secs:
            insns = list(md.disasm(im.read(sec['va'], sec['size']), sec['va']))
            res = _error_immediates(insns)
            for k in found:
                found[k] = sorted(set(found[k] + res[k]))
        kext_text_scan[label] = found

    query = _analyze_query_nonce(APPLE_IMAGE4, ctx, md, resolver, pins)
    mag_chain = _analyze_magazine_chain(ctx, md, resolver, pins)
    boot_manifest = _analyze_boot_manifest(ctx, md, resolver, pins)

    # expert dispatcher trampolines
    trampolines = {}
    for friendly in ('expert_entangle_nonce', 'expert_query_nonce', 'expert_get_magazine'):
        fn = Function(ctx['images'][APPLE_IMAGE4], resolver._names[APPLE_IMAGE4], pins[friendly]['address'], md)
        slot = 'unknown'
        for i in fn.insns:
            m = re.fullmatch(r'x16, \[x0, #(0x[0-9a-fA-F]+)\]', i.op_str)
            if i.mnemonic == 'ldr' and m:
                slot = m.group(1)
                break
        trampolines[friendly] = {
            'start': hex(fn.start), 'end': hex(fn.end),
            'instructions': [{'address': hex(i.address), 'mnemonic': i.mnemonic, 'operands': i.op_str} for i in fn.insns],
            'expert_slot': slot,
            'resolves_at_runtime_only': True,
        }

    result = {
        'tool': 'image4_nonce_contract',
        'kernel_cache': {'path': ctx['path'], 'size': len(ctx['data']), 'sha256': ctx['digest'], 'base': hex(ctx['kc'].base)},
        'kexts': {name: {'entry_va': hex(va), 'entry_fileoff': hex(off), 'base': hex(ctx['images'][name].base)}
                  for name, (va, off) in expected_entries.items()},
        'verified_symbols': {k: {'symbol': v['symbol'], 'address': hex(v['address']), 'entry': v['entry']}
                             for k, v in pins.items()},
        'entangle': entangle,
        'query_nonce': query,
        'magazineEntangleSlots': mag_chain,
        'boot_manifest_hash': boot_manifest,
        'expert_trampolines': trampolines,
        'error_code_immediates_in_kext_text': kext_text_scan,
        'error_code_mapping_reference': {
            '0xe00002c7': 'kIOReturnUnsupported (IOKit IOReturn convention)',
            '0xe00002c2': 'kIOReturnBadArgument (IOKit IOReturn convention)',
            'evidence': 'Generated from the pinned kexts as mov #0x2c7/movk #0xe000 or mov #0x2c2/movk #0xe000 at the '
                        'addresses recorded in error_code_immediates_in_kext_text.',
            'note': 'These IOReturn values are produced by other components (e.g. prepared SoftwareAES) and are not '
                    'compared as immediates by entangle; entangle panics on any nonzero return.',
        },
        'software_aes_reference': {
            'source': 'out/v09/beta5/SoftwareAES/NativeAES.cpp (unmodified source read only, not executed or patched)',
            'performAES_IOMemoryDescriptor': {
                'bad_request_return': '0xe00002c2 (kIOReturnBadArgument) when input/output/key null, bytes 0, bytes '
                                      'not a multiple of 16, or key bits not in {128,192,256}',
                'unsupported_selector_return': '0xe00002c7 (kIOReturnUnsupported) when (key->selector & 0x7fffffff)!=0 '
                                               'or op>5, unless a raw selector is accepted by derivedDeviceKey/local '
                                               'selectors',
                'note': 'This is source-level behavior of the beta.5 software driver, not a runtime observation.',
            },
        },
        'unknowns': sorted(set(unknowns + [
            'runtime value of the AES key selected by 0x8a4 (not present in the kext image)',
            'whether an IOAESAccelerator service is present at runtime and which provider backs it',
            'the expert implementation installed at slot +0x110 (runtime-bound function pointer)',
            'runtime nonce contents, nonce length, chip pointer and nonce slot availability',
            'the exact numeric IOReturn returned by performAES at runtime',
        ])),
    }
    return result


def format_summary(result) -> str:
    e = result['entangle']
    lines = []
    add = lines.append
    add('Image4 EL2 nonce entangle contract (static, read-only)')
    add(f"kernel cache : {result['kernel_cache']['sha256']} ({result['kernel_cache']['size']} bytes)")
    add(f"AppleImage4  : {result['kexts'][APPLE_IMAGE4]['entry_va']}  Image4: {result['kexts'][IMAGE4]['entry_va']}")
    add('')
    add(f"_darwin_el2_entangle_nonce {e['start']}..{e['end']} ({e['size']:#x} bytes, {e['instructions']} instructions)")
    k = e['key']
    add(f"  IOAESKeyData : bits={k['bits']} (imm {k['bits_immediate']}), selector={k['selector']}"
        f" ({hex(k['selector']) if isinstance(k['selector'], int) else 'unknown'}, imm 0x8a4), selector_offset={k['selector_offset']}")
    add(f"  key material : zero bytes at {k['key_bytes_stack_range']} before call; real key source = {k['key_material_source']}")
    add(f"  operation    : op={e['operation']['value']} ({e['operation']['meaning']})")
    iv = e['iv']
    add(f"  IV           : present={iv['present']} register={iv['argument_register']} stack={iv['stack_offset']} "
        f"initial={iv['initial_value']} derived_from_input={iv['derived_from_input_nonce']}")
    add(f"  performAES   : call {e['perform_aes_call']['call_site']} -> slot {e['perform_aes_call']['vtable_dispatch_offset']} "
        f"= {e['perform_aes_call']['resolved_method'].get('resolved_symbol')}")
    add(f"  return addr  : {e['perform_aes_call']['return_address']} (entangle+{e['perform_aes_call']['return_address_offset_from_entangle']})")
    for reg in ('x0', 'x1', 'x2', 'x3', 'x4', 'w5', 'x6', 'x7'):
        a = e['perform_aes_call']['args'][reg]
        add(f"    {reg:<2} <- {a['instruction']:<24} = {a['value']}  [{a['meaning']}]")
    add(f"  stack args   : {e['perform_aes_call']['stack_args']}")
    pc = e['post_call_error_check']
    add(f"  post-call    : {pc['call_return_address']} {pc['instruction']} -> {pc['comparison']}")
    add(f"  error imms   : in entangle {e['error_code_immediates']}; compared against w0: {e['error_code_comparisons']}")
    for label, found in result['error_code_immediates_in_kext_text'].items():
        add(f"    {label}: 0xe00002c7 at {found['0xe00002c7']}; 0xe00002c2 at {found['0xe00002c2']}")
    add(f"  SoftwareAES  : {result['software_aes_reference']['performAES_IOMemoryDescriptor']}")
    add(f"  w19 status   : {[hex(s['value']) for s in e['error_status_values_assigned_to_w19']]}")
    add('  panic sites  :')
    for p in e['panic_sites']:
        add(f"    {p['panic_call']}  {p['format_string']!r}  (via {p.get('via_cold_function', 'direct')})")
    add('  BL targets   :')
    for c in e['bl_calls']:
        extra = f" [stub {c.get('stub')} -> slot {c.get('slot')}]" if c.get('via') == 'stub' else ''
        add(f"    {c['address']} -> {c['symbol']}{extra}")
    add('')
    q = result['query_nonce']
    add(f"_darwin_el2_query_nonce {q['start']}..{q['end']} ({q['size']:#x} bytes)")
    add(f"  selector 0x8a4 used = {q['uses_selector_0x8a4']}; blraa present = {q['contains_blraa']}; "
        f"uses AES/isKeySupported = {q['uses_perform_aes_or_is_key_supported']}")
    add('')
    m = result['magazineEntangleSlots']
    add(f"_magazineEntangleSlots {m['start']}..{m['end']} chain:")
    add('  ' + ' -> '.join(m['call_chain']))
    for link in m['verified_links']:
        add(f"  link {link['from']} -> {link['to']} at {link['call_sites']}")
    enc = m['encryptData']
    add(f"  encryptData: bits={enc['key_bits']} selector={enc['key_selector']} op={enc['operation']['value']} "
        f"iv={enc['iv']}")
    add(f"  crypto service global={enc['crypto_service_global']}, skips AES if NULL={enc['skips_aes_when_crypto_service_is_null']}")
    add(f"  AES-failure path: {enc['aes_failure_path']}")
    ei = m['encryptInit']
    add(f"  encryptInit {ei['start']}..{ei['end']}: hardcoded entangle flag true={ei['hardcoded_entangle_flag_true']} "
        f"chosen check skipped={ei['chosen_entangle_nonce_check_skipped']}")
    add(f"    gid-aes-key chosen call={ei['gid_aes_key_chosen_call']}; zero branch={ei['gid_aes_key_zero_branch']}")
    add(f"    IOAESAccelerator lookup calls={ei['ioaes_accelerator_service_lookup_calls']}")
    add(f"    safeMetaCast={ei['safe_meta_cast_call']}; cryptoService store={ei['crypto_service_global_store']}")
    add(f"  Image4::start order ok = {m['caller_Image4_start']['sequence_encryptInit_storageInit_magazineInit_magazineInitSlots_magazineEntangleSlots']}")
    add(f"  Image4::start on entangle error = {m['caller_Image4_start']['on_entangle_error']}")
    add('')
    bm = result['boot_manifest_hash']
    add('boot-manifest-hash relation:')
    add(f"  _image4DeviceGetBootManifestHash: expert slot {bm['image4DeviceGetBootManifestHash']['expert_slot_checked']} "
        f"NULL -> return {bm['image4DeviceGetBootManifestHash']['missing_slot_return']}; tail call "
        f"{bm['image4DeviceGetBootManifestHash']['tail_call']}")
    add(f"  EL2 property digest: {bm['darwin_el2_query_property_digest']['boot_manifest_hash_property']}")
    add(f"  Image4 previous-stage lookup: {bm['Image4_darwinGetPreviousStageDigest']['chosen_boot_manifest_hash_lookup']}")
    add(f"  magazineInit calls getBootManifestHash at {bm['magazineInit']['calls_image4DeviceGetBootManifestHash']}, "
        f"compare at {bm['magazineInit']['compare_call']}, storage write at {bm['magazineInit']['storage_write_call']}, "
        f"key={bm['magazineInit']['magazine_storage_key']!r}")
    add(f"  read_storage tail: {bm['darwin_el2_read_storage']['tail_call']}")
    add(f"  get_magazine: {[i['mnemonic'] + ' ' + i['operands'] for i in bm['darwin_el2_get_magazine']['instructions']]}")
    add(f"  EL2 boot entangle gate: {bm['darwin_el2_boot_entangle_gate']}")
    add('')
    add('expert trampolines (runtime-bound function pointers):')
    for name, t in result['expert_trampolines'].items():
        add(f"  {name} {t['start']}: slot {t['expert_slot']}  -> " +
            '; '.join(f"{i['mnemonic']} {i['operands']}" for i in t['instructions']))
    add('')
    add('unknowns:')
    for u in result['unknowns']:
        add('  - ' + u)
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cache', nargs='?', default=str(DEFAULT_CACHE), help='kernelcache.decompressed (default: pinned 26C5035r build)')
    parser.add_argument('--json', action='store_true', help='emit the complete deterministic JSON contract')
    args = parser.parse_args(argv)
    try:
        result = analyze(args.cache)
    except ContractError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(format_summary(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
