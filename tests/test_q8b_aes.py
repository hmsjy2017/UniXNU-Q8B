"""Host controls for the isolated SoftwareAES build. No prelinked kernel required."""
import hashlib
from contextlib import redirect_stdout
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import q8b_aes as aes
import qemu_provider as provider
from q8b_aes_link import adapters
from qemu_provider import MAGAZINE_KEY, NODE_GET, NVRAM_GET, WAIT, state, check_events, check_handoff, check_panic_site, check_root_path, trace_inputs
from devlog import analyze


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
    def test_entry_readback(self):
        base, phys, page = provider.BASE, provider.PA, provider.PAGE
        meta = dict(entry=hex(base+4), span=page)
        args_pa, tree_pa, disk_pa = phys+page, phys+2*page, phys+3*page
        cache_pa = disk_pa+provider.STATIC.size
        cache = bytes(445664)
        tree = b'fixture'
        args = bytearray(108)
        struct.pack_into('<II4Q', args, 0, 0x20002, 0, base, phys, provider.WINDOW,
                         provider.align(cache_pa+len(cache)))
        struct.pack_into('<QI', args, 96, base+2*page, len(tree))
        slots = {'RAMDisk': struct.pack('<QQ', disk_pa, provider.STATIC.size),
                 'TrustCache': struct.pack('<QQ', cache_pa, len(cache))}
        image = io.BytesIO(bytes(2*page)+tree)
        reads = []

        class CPU:
            pointer = args_pa
            def resume(self, pc):
                if pc != phys+4:
                    raise AssertionError('wrong entry')
                return (self.pointer,)

            def memory(self, addr, size):
                reads.append(addr)
                if addr == args_pa:
                    return args
                if addr == tree_pa:
                    return tree
                if not (cache_pa <= addr < cache_pa+len(cache) and 0 < size <= 512):
                    raise AssertionError('unexpected memory read')
                return cache[addr-cache_pa:addr-cache_pa+size]

        cpu = CPU()
        digest = hashlib.sha256(cache).hexdigest()
        with patch.object(provider, 'root_policy', side_effect=lambda data: data), \
                patch.object(provider, 'decode', return_value={'chosen': {'memory-map': slots}}), \
                patch.object(provider, 'STATIC_SHA', digest), redirect_stdout(io.StringIO()) as out:
            provider.check_entry(cpu, meta, image)
            seen = analyze(out.getvalue())['observations']
            self.assertEqual(seen['image4_entry_cache_sha256'], digest)
            self.assertEqual(seen['image4_entry_adt_sha256'], hashlib.sha256(tree).hexdigest())
            reads.clear()
            with patch.object(cpu, 'pointer', 0), self.assertRaisesRegex(ValueError, 'pointer'):
                provider.check_entry(cpu, meta, image)
            self.assertEqual(reads, [])
            for offset in (0, 8, 16, 24, 32, 96, 104):
                args[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    provider.check_entry(cpu, meta, image)
                args[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'readback'):
                provider.check_entry(cpu, meta, io.BytesIO(bytes(3*page)))
            with patch.dict(slots, TrustCache=bytes(16)), self.assertRaisesRegex(ValueError, 'memory map'):
                provider.check_entry(cpu, meta, image)
            self.assertNotIn(cache_pa, reads)
            with patch.object(provider, 'STATIC_SHA', 'wrong'), self.assertRaisesRegex(ValueError, 'cache'):
                provider.check_entry(cpu, meta, image)

    def test_provider_rejects_unexpected_key_counters(self):
        names = ['q8b_aes_state', 'q8b_aes_family_result', 'native_aes_kat_status', 'native_aes_registered',
                 'native_aes_completed', 'native_aes_unsupported_key', 'native_aes_local_hw_key_uses',
                 'native_aes_nonce_key_uses', 'native_aes_bad_requests']
        sym = {'_'+n: n for n in names}
        values = dict.fromkeys(names, 0)
        values.update(q8b_aes_state=6, native_aes_kat_status=1, native_aes_registered=1, native_aes_completed=3)

        class CPU:
            def memory(self, addr, size):
                return struct.pack('<I', values[addr])[:size]

        with redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(state(CPU(), sym), (6, 0, 1, 1))
            observed = analyze(stream.getvalue())['observations']
            for field in names[5:]:
                self.assertEqual(observed[field], 0)
                with self.subTest(field=field), patch.dict(values, {field: 1}):
                    with self.assertRaisesRegex(ValueError, field.removeprefix('native_aes_')):
                        state(CPU(), sym)

    def test_ramdisk_policy_branch(self):
        sites = dict(enumerate(['SecureRootName', 'ramdisk', 'root_branch_end', 'rootauth_result']))
        def trace(*pairs):
            return ''.join(f'PC={pc:016x} X00={val:016x}\n' for pc, val in pairs)

        platform = (0, 0xe00002c7)
        with redirect_stdout(io.StringIO()) as out:
            check_root_path(trace(platform, (1, 1), (2, 1)), sites)
            self.assertEqual(analyze(out.getvalue())['observations']['image4_root_path'][0],
                             'SecureRootName:0xe00002c7')
            for invalid in [trace((0, 0), (1, 1), (2, 1)), trace(platform, (1, 0), (2, 1)),
                            trace(platform, (1, 1), (3, 0), (2, 1)), trace(platform, (1, 1))]:
                with self.assertRaises(ValueError):
                    check_root_path(invalid, sites)

    def test_init_boundary(self):
        names = ('mount', 'mount_return', 'IOSecureBSDRoot', 'bsd_utaskbootstrap',
                 'load_init_program', 'load_init_program_at_path', 'Image4_start', 'manifest_lookup')
        watch = dict(enumerate(names))

        def trace(*pcs):
            return ''.join(f'PC={pc:016x} X00={0:016x}\n' for pc in pcs)

        with redirect_stdout(io.StringIO()) as output:
            check_handoff(trace(0, 1, 2, 3, 6, 7), watch, True)
            self.assertEqual(analyze(output.getvalue())['observations']['image4_handoff_order'][-2:],
                             ['Image4_start', 'manifest_lookup'])
            check_handoff(trace(0, 1, 2, 3, 4, 5, 5), watch, False)
            for bad in (trace(0, 1, 2, 3, 4, 6, 7), trace(0, 1, 3, 6, 7),
                        trace(0, 1, 2, 3, 7, 6), trace(0, 1, 2, 3, 6, 7).replace('X00=0', 'X00=1')):
                with self.assertRaises(ValueError):
                    check_handoff(bad, watch, True)

    def test_magazine_panic_site(self):
        class CPU:
            def memory(self, addr, n):
                return {0x100: struct.pack('<QQQ', code, 0x200, line), 0x200: filename}[addr][:n]

        for code, line, filename in [(7, 45, b'IOKit.cpp\0'), (6, 45, b'IOKit.cpp\0'),
                                     (7, 46, b'IOKit.cpp\0'), (7, 45, b'Other.cpp\0')]:
            with self.subTest(code=code, line=line, filename=filename), redirect_stdout(io.StringIO()) as log:
                if (code, line, filename) == (7, 45, b'IOKit.cpp\0'):
                    check_panic_site(CPU(), 0x100)
                    self.assertEqual(analyze(log.getvalue())['observations']['image4_panic_site'], 'IOKit.cpp:45')
                else:
                    with self.assertRaises(ValueError):
                        check_panic_site(CPU(), 0x100)

    def test_image4_order(self):
        sym = {WAIT: 1, '_q8b_start_software_aes': 2, '_process_signature': 3,
               'image4_start': 4, 'storage_result': 5, 'manifest_result': 6, 'complete': 7}

        def log(*pcs):
            return ''.join(f'PC={pc:016x} X00={7:016x} X01=ffffffffffffffff X30={12:016x}\n' for pc in pcs)

        with redirect_stdout(io.StringIO()):
            check_events(log(1, 2, 3), sym, 8, False)
            check_events(log(1, 2, 12, 3), sym, 8, True)
            check_events(log(1, 2, 12, 4, 5, 6), sym, 8, True, True)
            for bad in (log(1, 2, 3), log(2, 1, 12, 3), log(1, 2, 12, 7, 3),
                        log(1, 2, 12, 3).replace('X00=0000000000000007', 'X00=0000000000000000')):
                with self.assertRaises(ValueError):
                    check_events(bad, sym, 8, True)
        result = analyze('provider q8b_aes_state=-9 native_aes_registered=0\n'
                         'Image4 service=IOAESAccelerator timeout=UINT64_MAX wait hook signature')
        self.assertEqual(result['observations']['q8b_aes_state'], -9)
        self.assertEqual(result['milestones'], ['service_wait'])

    def test_image4_inputs(self):
        path = [('nvram_cast', {0: 11}), ('_darwinExpertGetChosen', {0: 2, 30: 'command_result'}),
                ('command_result', {0: 7}), ('mutation_flag', {8: 0}), ('magazine_read', {}),
                ('_storageRead', {0: 3, 30: 'storage_result'}),
                (NVRAM_GET, {0: 11, 1: 3, 30: 'nvram_value'}), ('nvram_value', {0: 0}),
                ('storage_result', {0: 7}), ('_image4DeviceGetBootManifestHash', {30: 'manifest_result'}),
                ('_darwinExpertGetChosen', {0: 4, 30: 90}), (NODE_GET, {0: 12, 1: 4, 30: 90}),
                ('chosen_value', {0: 0}), ('manifest_result', {0: 7}), ('magazine_result', {0: 7})]
        stops = ['_panic', '_process_signature', 'complete', '_storageWrite',
                 '_load_init_program', '_load_init_program_at_path']
        sym = {k: k for k in [n for n, _ in path]+stops}

        class CPU:
            def memory(self, addr, size):
                return {2: b'boot-command', 3: MAGAZINE_KEY, 4: b'boot-manifest-hash'}[addr]+b'\0'

            def resume(self, *pcs):
                if not {'_load_init_program', '_load_init_program_at_path'} <= set(pcs):
                    raise AssertionError('missing init boundary')
                name, values = next(self.events)
                return {32: name, **values}

        cpu = CPU()
        with redirect_stdout(io.StringIO()) as output:
            cpu.events = iter(path)
            trace_inputs(cpu, sym)
        facts = analyze(output.getvalue())['observations']
        self.assertEqual(facts['image4_krn.zine'], 'null')
        self.assertEqual(facts['image4_magazine'], 7)
        for index, change in [(0, {0: 0}), (3, {8: 1}), (5, {30: 'other'}), (6, {0: 12}),
                              (7, {0: 1}), (10, {0: 2}), (11, {0: 0}), (12, {0: 1}),
                              (13, {0: 0}), (14, {0: 0}), (14, {32: '_storageWrite'})]:
            with self.subTest(index=index, change=change), redirect_stdout(io.StringIO()):
                events = path.copy()
                name, regs = events[index]
                events[index] = name, {**regs, **change}
                cpu.events = iter(events)
                with self.assertRaises(ValueError):
                    trace_inputs(cpu, sym)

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
