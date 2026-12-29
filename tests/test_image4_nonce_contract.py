"""Tests for the read-only Image4 EL2 nonce contract tool.

The real pinned kernel cache is only read; synthetic tampered inputs live in
memory or in a temporary directory and must be rejected before disassembly.
"""
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import image4_nonce_contract as contract  # noqa: E402


class Image4NonceContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cache_path = Path(contract.DEFAULT_CACHE)
        if not cls.cache_path.is_file():
            raise unittest.SkipTest(f'pinned kernel cache missing: {cls.cache_path}')
        # The tool imports kc_image/capstone lazily. Skip (not error) on hosts
        # without the pinned kit or capstone (e.g. the Ubuntu host CI job).
        try:
            contract._load_dependencies()
        except contract.ContractError as exc:
            raise unittest.SkipTest(str(exc)) from exc
        # Fail loudly (not skip) if the cache is truncated/malformed.
        cls.raw = cls.cache_path.read_bytes()
        cls.result = contract.analyze(cls.cache_path)

    def test_cache_identity_and_kexts(self):
        kc = self.result['kernel_cache']
        self.assertEqual(kc['sha256'], contract.CACHE_SHA256)
        self.assertEqual(kc['size'], contract.CACHE_SIZE)
        self.assertEqual(kc['base'], hex(contract.KERNEL_BASE))
        self.assertEqual(self.result['kexts']['com.apple.security.AppleImage4']['entry_va'], '0xfffffe00074dd3a0')
        self.assertEqual(self.result['kexts']['com.apple.security.Image4']['entry_va'], '0xfffffe0007c83550')

    def test_entangle_symbol_and_extent(self):
        e = self.result['entangle']
        self.assertEqual(e['start'], '0xfffffe00095922e4')
        self.assertEqual(e['end'], '0xfffffe0009592728')
        self.assertEqual(e['size'], 0x444)
        self.assertTrue(e['fully_decoded'])
        self.assertEqual(self.result['verified_symbols']['darwin_el2_entangle_nonce']['symbol'],
                         contract.PINS['com.apple.security.AppleImage4']['darwin_el2_entangle_nonce'][0])

    def test_key_descriptor_bits_selector_offsets(self):
        k = self.result['entangle']['key']
        self.assertEqual(k['bits'], 128)
        self.assertEqual(k['bits_immediate'], '0x80')
        self.assertEqual(k['bits_offset'], 0)
        self.assertEqual(k['selector'], 0x8a4)
        self.assertEqual(k['selector_decimal'], 2212)
        self.assertEqual(k['selector_offset'], 36)
        self.assertEqual(k['selector_setup_address'], '0xfffffe0009592344')
        self.assertEqual(k['descriptor_stack_offset'], '0x3c')
        self.assertEqual(k['key_bytes_initial_value'], 'zero')
        self.assertEqual(k['stack_writes_to_key_bytes_before_call'], [])
        self.assertIn('unknown', k['key_material_source'])

    def test_key_instruction_addresses(self):
        ins = {i['meaning']: i for i in self.result['entangle']['key_instructions']}
        self.assertEqual(self.result['entangle']['key_instructions'][3]['operands'], 'w8, #0x80')
        self.assertEqual(self.result['entangle']['key_instructions'][4]['operands'], 'w8, [sp, #0x3c]')
        self.assertEqual(self.result['entangle']['key_instructions'][5]['operands'], 'w8, #0x8a4')
        self.assertEqual(self.result['entangle']['key_instructions'][6]['operands'], 'w8, [sp, #0x60]')
        self.assertTrue(all(i['status'] == 'verified' for i in self.result['entangle']['key_instructions']))

    def test_operation_and_iv(self):
        e = self.result['entangle']
        self.assertEqual(e['operation']['value'], 0)
        self.assertEqual(e['operation']['setup_address'], '0xfffffe00095925d0')
        self.assertEqual(e['perform_aes_call']['args']['x3']['setup_address'], '0xfffffe00095925cc')
        iv = e['iv']
        self.assertTrue(iv['present'])
        self.assertEqual(iv['argument_register'], 'x4')
        self.assertEqual(iv['stack_offset'], '0x28')
        self.assertEqual(iv['pointer_setup_address'], '0xfffffe00095925b4')
        self.assertEqual(iv['initialization_address'], '0xfffffe000959234c')
        self.assertEqual(iv['initial_value'], '16 zero bytes')
        self.assertFalse(iv['derived_from_input_nonce'])
        self.assertEqual(iv['stack_writes_before_call'], [])

    def test_perform_aes_call_site_and_arguments(self):
        call = self.result['entangle']['perform_aes_call']
        self.assertEqual(call['call_site'], '0xfffffe00095925dc')
        self.assertEqual(call['return_address'], '0xfffffe00095925e0')
        self.assertEqual(call['return_address_offset_from_entangle'], '0x2fc')
        self.assertEqual(call['vtable_dispatch_offset'], '0x890')
        self.assertIn('performAES', call['resolved_method']['resolved_symbol'])
        self.assertIn('IOMemoryDescriptor', call['resolved_method']['resolved_symbol'])
        args = call['args']
        self.assertEqual(args['x0']['instruction'], 'mov x0, x21')
        self.assertEqual(args['x1']['instruction'], 'mov x1, x23')
        self.assertEqual(args['x2']['instruction'], 'mov x2, x24')
        self.assertEqual(args['x3']['instruction'], 'mov x3, x22')
        self.assertEqual(args['x4']['instruction'], 'add x4, sp, #0x28')
        self.assertEqual(args['w5']['instruction'], 'mov w5, #0')
        self.assertEqual(args['x6']['instruction'], 'add x6, sp, #0x3c')
        self.assertEqual(args['x7']['instruction'], 'mov x7, #0')
        self.assertEqual(args['w5']['value'], 0)
        self.assertEqual(args['x7']['value'], 0)
        self.assertEqual(call['stack_args']['outputOffset'], 0)
        self.assertEqual(call['stack_args']['completion'], 'NULL')
        self.assertEqual(call['stack_args']['refcon'], 'NULL')

    def test_post_call_error_handling_and_panics(self):
        e = self.result['entangle']
        pc = e['post_call_error_check']
        self.assertEqual(pc['call_return_address'], '0xfffffe00095925e0')
        self.assertEqual(pc['comparison'], 'nonzero w0 (low 32 bits of IOReturn) -> panic; zero -> continue')
        self.assertEqual(e['error_code_immediates'], {'0xe00002c7': [], '0xe00002c2': []})
        self.assertEqual(e['error_code_comparisons']['0xe00002c7'], [])
        self.assertEqual(e['error_code_comparisons']['0xe00002c2'], [])
        self.assertEqual(e['error_code_comparisons']['zero'], ['0xfffffe00095925e0'])
        panics = {p['format_string']: p for p in e['panic_sites']}
        fmt = 'panic: encryption failed: 0x%lx'
        self.assertIn(fmt, panics)
        self.assertEqual(panics[fmt]['panic_call'], '0xfffffe0009592724')
        self.assertEqual(panics[fmt]['panic_symbol'], '__ZL11__panic_npxPKcz')
        self.assertIn('panic: failed to allocate memory descriptor: len = %lu', panics)
        self.assertIn('panic: failed to prepare memory descriptor: 0x%lx', panics)
        self.assertIn('panic: failed to complete memory descriptor: 0x%lx', panics)
        self.assertIn('panic: IOAESAccelerator', panics)
        # the post-call nonzero branch targets the encryption-failed panic block
        self.assertEqual(e['post_call_sites']['perform_aes_failure_panic_call'], '0xfffffe0009592724')
        self.assertEqual(e['post_call_sites']['perform_aes_failure_panic_block'], '0xfffffe0009592714')

    def test_error_code_immediates_in_kext_text(self):
        scan = self.result['error_code_immediates_in_kext_text']
        self.assertEqual(scan['com.apple.security.AppleImage4']['0xe00002c7'], ['0xfffffe000958a300'])
        self.assertEqual(scan['com.apple.security.AppleImage4']['0xe00002c2'], ['0xfffffe000958a100'])
        self.assertIn('0xfffffe000b4ff12c', scan['com.apple.security.Image4']['0xe00002c7'])
        self.assertIn('0xfffffe000b4ffc70', scan['com.apple.security.Image4']['0xe00002c2'])

    def test_query_nonce_does_not_use_aes_selector(self):
        q = self.result['query_nonce']
        self.assertEqual(q['start'], '0xfffffe00095921e4')
        self.assertEqual(q['end'], '0xfffffe00095922e4')
        self.assertFalse(q['uses_selector_0x8a4'])
        self.assertFalse(q['contains_blraa'])
        self.assertFalse(q['uses_perform_aes_or_is_key_supported'])
        self.assertTrue(q['fully_decoded'])

    def test_magazine_entangle_slots_chain(self):
        m = self.result['magazineEntangleSlots']
        self.assertEqual(m['start'], '0xfffffe000b50c014')
        self.assertEqual(m['end'], '0xfffffe000b50c0bc')
        self.assertEqual(m['call_chain'], ['magazineEntangleSlots', 'slotEntangle', 'slotEntangleWithPlainText',
                                           'encryptData', 'IOAESAccelerator::performAES(IOMemoryDescriptor overload)'])
        for link, site in zip(m['verified_links'], ['0xfffffe000b50c04c', '0xfffffe000b50c638', '0xfffffe000b50c244']):
            self.assertEqual(link['call_sites'], [site])
        enc = m['encryptData']
        self.assertEqual(enc['key_bits'], 128)
        self.assertEqual(enc['key_selector'], '0x8a4')
        self.assertEqual(enc['operation']['value'], 0)
        self.assertTrue(enc['iv']['present'])
        self.assertEqual(enc['iv']['stack_offset'], '0x48')
        self.assertTrue(enc['skips_aes_when_crypto_service_is_null'])
        self.assertEqual(enc['aes_failure_path']['cbnz_site'], '0xfffffe000b50d910')
        self.assertEqual(enc['aes_failure_path']['cold_call_site'], '0xfffffe000b50dae4')
        self.assertEqual(enc['aes_failure_path']['panic']['format_string'],
                         '"Image4: unable to encrypt plain-text using the AES service" @%s:%d')
        self.assertEqual(enc['unknowns'], [])

    def test_image4_start_order_and_error(self):
        s = self.result['magazineEntangleSlots']['caller_Image4_start']
        self.assertTrue(s['sequence_encryptInit_storageInit_magazineInit_magazineInitSlots_magazineEntangleSlots'])
        err = s['on_entangle_error']
        self.assertEqual(err['call_site'], '0xfffffe000b4ff3f0')
        self.assertEqual(err['cold']['panic_call'], '0xfffffe000b50e1c8')
        self.assertEqual(err['cold']['format_string'],
                         '"Image4: unable to entangle magazine slots: %u" @%s:%d')

    def test_encrypt_init_gid_aes_key_gate_and_service_lookup(self):
        ei = self.result['magazineEntangleSlots']['encryptInit']
        self.assertEqual(ei['start'], '0xfffffe000b50d5bc')
        self.assertEqual(ei['end'], '0xfffffe000b50d75c')
        self.assertTrue(ei['hardcoded_entangle_flag_true'])
        self.assertTrue(ei['chosen_entangle_nonce_check_skipped'])
        self.assertEqual(ei['gid_aes_key_chosen_call']['symbol'], '_darwinExpertGetChosen')
        self.assertEqual(ei['gid_aes_key_chosen_call']['address'], '0xfffffe000b50d658')
        self.assertEqual(ei['gid_aes_key_zero_branch']['cbz_address'], '0xfffffe000b50d6c4')
        lookups = [c['symbol'] for c in ei['ioaes_accelerator_service_lookup_calls']]
        self.assertEqual(lookups, ['__ZN9IOService15serviceMatchingEPKcP12OSDictionary',
                                   '__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy'])
        self.assertEqual(ei['safe_meta_cast_call']['symbol'],
                         '__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass')
        self.assertEqual(ei['crypto_service_global_store'], '0xfffffe000b50d708')
        self.assertEqual(ei['string_literals'].get('0xfffffe0007c8718c'), 'gid-aes-key')
        self.assertEqual(ei['string_literals'].get('0xfffffe0007c86e92'), 'IOAESAccelerator')

    def test_boot_manifest_hash_relationship(self):
        bm = self.result['boot_manifest_hash']
        bmh = bm['image4DeviceGetBootManifestHash']
        self.assertEqual(bmh['expert_slot_checked'], '0x110')
        self.assertEqual(bmh['missing_slot_return'], 8)
        self.assertEqual(bmh['resolved_implementation'], 'unknown')
        prop = bm['darwin_el2_query_property_digest']['boot_manifest_hash_property']
        self.assertEqual(prop['property_name'], 'boot-manifest-hash')
        self.assertEqual(prop['property_id'], 10)
        self.assertEqual(prop['property_name_address'], '0xfffffe00074f0762')
        self.assertEqual(prop['read_call_site'], '0xfffffe0009592f94')
        prev = bm['Image4_darwinGetPreviousStageDigest']['chosen_boot_manifest_hash_lookup']
        self.assertEqual(prev['string'], 'boot-manifest-hash')
        self.assertEqual(prev['call_site'], '0xfffffe000b501714')
        self.assertEqual(prev['api'], '_darwinExpertGetChosen')
        mag = bm['magazineInit']
        self.assertEqual(mag['magazine_storage_key'], '40A0DDD2-77F8-4392-B4A3-1E7304206516:krn.zine')
        self.assertEqual(mag['calls_image4DeviceGetBootManifestHash'], ['0xfffffe000b50bd1c', '0xfffffe000b50bde0'])
        self.assertEqual(mag['compare_call'], '0xfffffe000b50bea0')
        self.assertEqual(mag['storage_write_call'], '0xfffffe000b50be34')
        rs = bm['darwin_el2_read_storage']
        self.assertEqual(rs['tail_call']['symbol'], '__Z22darwin_read_iokit_nodeP15IORegistryEntryPKcPvPm')
        gm = bm['darwin_el2_get_magazine']
        self.assertEqual([i['mnemonic'] for i in gm['instructions']], ['bti', 'ldr', 'ldr', 'ret'])
        gate = bm['darwin_el2_boot_entangle_gate']
        self.assertEqual(gate['property_name'], 'entangle-nonce')
        self.assertEqual(gate['state_offset'], 0x10e)
        self.assertEqual(gate['store_call_site'], '0xfffffe0009591820')

    def test_expert_trampolines_are_runtime_bound(self):
        t = self.result['expert_trampolines']
        self.assertEqual(t['expert_entangle_nonce']['expert_slot'], '0x98')
        self.assertEqual(t['expert_query_nonce']['expert_slot'], '0x90')
        self.assertEqual(t['expert_get_magazine']['expert_slot'], '0xf0')
        self.assertTrue(all(v['resolves_at_runtime_only'] for v in t.values()))

    def test_unknowns_are_explicit(self):
        unknown = self.result['unknowns']
        joined = '\n'.join(unknown)
        for needle in ('0x8a4', 'IOAESAccelerator', 'expert implementation', 'IOReturn'):
            self.assertIn(needle, joined)

    def test_deterministic_json_and_sha_only_reading(self):
        # two independent analyses of the same file are byte-identical
        again = contract.analyze(self.cache_path)
        a = json.dumps(self.result, sort_keys=True)
        b = json.dumps(again, sort_keys=True)
        self.assertEqual(a, b)
        # CLI --json emits the same JSON document
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = contract.main([str(self.cache_path), '--json'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue()), self.result)
        # the cache file was not modified
        self.assertEqual(hashlib.sha256(self.cache_path.read_bytes()).hexdigest(), contract.CACHE_SHA256)

    def test_readable_summary_contains_core_facts(self):
        text = contract.format_summary(self.result)
        for needle in ('d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9',
                       'selector=2212 (0x8a4, imm 0x8a4)', 'op=0', 'present=True register=x4',
                       '0xfffffe00095925dc', 'panic: encryption failed: 0x%lx',
                       'selector 0x8a4 used = False', 'boot-manifest-hash'):
            self.assertIn(needle, text)

    # ---- rejection paths -------------------------------------------------
    def _assert_rejected(self, **overrides):
        with self.assertRaises(contract.ContractError) as cm:
            contract.analyze(self.cache_path, **overrides)
        return str(cm.exception)

    def test_reject_wrong_sha256(self):
        msg = self._assert_rejected(expected_sha256='0' * 64)
        self.assertIn('SHA-256 mismatch', msg)

    def test_reject_wrong_size(self):
        msg = self._assert_rejected(expected_size=contract.CACHE_SIZE + 1)
        self.assertIn('SHA-256 mismatch', msg)

    def test_reject_wrong_symbol_address(self):
        pins = {k: dict(v) for k, v in contract.PINS.items()}
        pins['com.apple.security.AppleImage4']['darwin_el2_entangle_nonce'] = ('_wrong_symbol', 0xfffffe00095922e4)
        msg = self._assert_rejected(expected_symbols=pins)
        self.assertIn('symbol address mismatch', msg)
        pins = {k: dict(v) for k, v in contract.PINS.items()}
        pins['com.apple.security.Image4']['magazineEntangleSlots'] = (
            pins['com.apple.security.Image4']['magazineEntangleSlots'][0], 0xfffffe000b50c018)
        msg = self._assert_rejected(expected_symbols=pins)
        self.assertIn('symbol address mismatch', msg)

    def test_reject_wrong_kext_entry(self):
        entries = dict(contract.ENTRIES)
        va, off = entries['com.apple.security.AppleImage4']
        entries['com.apple.security.AppleImage4'] = (va, off + 0x10)
        msg = self._assert_rejected(expected_entries=entries)
        self.assertIn('kext entry mismatch', msg)

    def test_reject_truncated_image_in_memory(self):
        truncated = self.raw[:len(self.raw) // 2]
        with self.assertRaises(contract.ContractError) as cm:
            contract.analyze(truncated)
        self.assertIn('SHA-256 mismatch', str(cm.exception))

    def test_reject_truncated_cache_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelcache.decompressed'
            path.write_bytes(self.raw[:100000])
            with self.assertRaises(contract.ContractError) as cm:
                contract.analyze(path)
            self.assertIn('SHA-256 mismatch', str(cm.exception))

    def test_reject_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(contract.ContractError) as cm:
                contract.analyze(Path(tmp) / 'absent')
            self.assertIn('cannot read kernel cache', str(cm.exception))

    def test_cli_rejection_exit_code_and_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'kernelcache.decompressed'
            path.write_bytes(b'not a kernel cache')
            err = io.StringIO()
            out = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                code = contract.main([str(path)])
            self.assertEqual(code, 2)
            self.assertEqual(out.getvalue(), '')
            self.assertIn('error: kernel cache SHA-256 mismatch', err.getvalue())

    def test_tampered_instruction_is_refused_by_digest_gate(self):
        """Patch the key bits immediate in a full-size copy: the digest gate must still refuse."""
        tampered = bytearray(self.raw)
        # file offset of entangle+0x58 (mov w8, #0x80) inside the cache
        ctx = contract._load(self.cache_path, contract.CACHE_SHA256, contract.CACHE_SIZE,
                             contract.ENTRIES, contract.PINS)
        file_off = ctx['images']['com.apple.security.AppleImage4'].offset(0xfffffe0009592320)
        tampered[file_off:file_off + 4] = b'\x00\x00\x00\x00'
        with self.assertRaises(contract.ContractError) as cm:
            contract.analyze(bytes(tampered))
        self.assertIn('SHA-256 mismatch', str(cm.exception))


if __name__ == '__main__':
    unittest.main()
