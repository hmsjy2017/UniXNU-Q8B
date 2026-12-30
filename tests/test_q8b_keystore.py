import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Q8BKeyStoreWiring(unittest.TestCase):
    def test_upstream_source_pin(self):
        source = ROOT / 'ci' / 'AppleKeyStoreState' / 'NativeKeyStoreEvents.cpp'
        self.assertEqual(
            hashlib.sha256(source.read_bytes()).hexdigest(),
            'b639d5c0b1c3469bfb748d57074eb8d2b9eb4f4882a7586d9b9ab4ebf0ce43de')
        for name in ('NativeKeyStoreCrypto.h', 'NativeKeyStoreKeybag.h',
                     'NativeKeyStoreKeybagFile.h', 'NativeKeyStorePasscodePolicy.h',
                     'NativeKeyStoreRefKey.h', 'NativeKeyStoreIdentityFile.h', 'LICENSE'):
            self.assertTrue((source.parent / name).is_file(), name)

    def test_root_build_links_late_service(self):
        script = (ROOT / 'scripts' / 'q8b_build_root_input.py').read_text(encoding='utf-8')
        self.assertIn('ci/AppleKeyStoreState/NativeKeyStoreEvents.cpp', script)
        self.assertIn('ci/Q8BKeyStoreProbe.cpp', script)
        self.assertIn('Q8B_KEYSTORE_STATE=1', script)
        self.assertIn('--remove-section=__DATA,__mod_init_func', script)
        self.assertIn("keystore / 'Q8BKeyStoreProbe.o'", script)
        self.assertIn("keystore / 'late.o'", script)

    def test_autoconf_calls_probe_after_iokit(self):
        patch = (ROOT / 'patches' / 'xnu' / 'q8b-keystore.patch').read_text(encoding='utf-8')
        series = (ROOT / 'patches' / 'xnu' / 'series').read_text(encoding='utf-8').splitlines()
        self.assertIn('q8b-software-aes.patch', series)
        self.assertIn('q8b-keystore.patch', series)
        self.assertLess(series.index('q8b-software-aes.patch'), series.index('q8b-keystore.patch'))
        self.assertIn('return result;', patch)
        self.assertIn('extern void native_keystore_probe(void);', patch)
        self.assertIn('native_keystore_probe();', patch)
        self.assertLess(patch.index('native_keystore_probe();'), patch.index('return result;'))

    def test_q8b_adapter_defines_diagnostic_storage(self):
        probe = (ROOT / 'ci' / 'Q8BKeyStoreProbe.cpp').read_text(encoding='utf-8')
        self.assertIn('extern "C" volatile char boot_progress_ext[8][48] = {};', probe)
        self.assertIn('void native_keystore_probe(void)', probe)
        self.assertIn('native_aks_state_enabled()', probe)
        self.assertNotIn('extern char boot_progress_ext[8][48];', probe)


if __name__ == '__main__':
    unittest.main()
