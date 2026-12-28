import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import ci_usb
import apfs_probe
import qemu_md0
import restore_probe
from report import decode

def fixture_kernel():
    base = 0xfffffff007004000
    image = struct.pack('<8I',0xfeedfacf,0x100000c,0x80000002,2,2,440,0,0)
    image += struct.pack('<II16s4Q4I',0x19,152,b'__TEXT',base,16384,0,16384,5,5,1,0)
    image += struct.pack('<16s16sQQ8I',b'__thread_starts',b'__TEXT',base+1024,8,1024,2,0,0,0,0,0,0)
    image += struct.pack('<4I',5,288,6,68)+bytes(256)+struct.pack('<QQ',base+4096,0)
    image = image.ljust(1024,b'\0') + struct.pack('<II',0,8192)
    return image.ljust(16384,b'\0')

class CI(unittest.TestCase):
    def test_restore_inputs(self):
        files = restore_probe.files()
        self.assertEqual(len(files), 60)
        self.assertTrue({'sbin/launchd', 'usr/lib/dyld'} <= files.keys())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk = root/'disk'
            disk.write_bytes(b'wrong component')
            with self.assertRaisesRegex(ValueError, 'BuildManifest'):
                restore_probe.extract(disk, disk, root/'payload')
            self.assertFalse((root/'payload').exists())
            expected = {'disk': ci_usb.sha(disk)}
            restore_probe.check_tree(root, expected)
            for path in (root/'extra', disk):
                path.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                    restore_probe.check_tree(root, expected)
                path.unlink()

    def test_restore_code_directory(self):
        code = bytes(16384) + b'tail'
        directory = struct.pack('>9I4B', 0xfade0c02, 152, 0x20400, 0, 88, 0, 0, 2, len(code), 32, 2, 0, 14)
        directory += bytes(48) + hashlib.sha256(code[:16384]).digest() + hashlib.sha256(code[16384:]).digest()
        signature = struct.pack('>5I', 0xfade0cc0, 172, 1, 0, 20) + directory
        self.assertEqual(restore_probe.check_signature(signature, code),
                         ((hashlib.sha256(directory).digest()[:20], 2), 2))
        for i, slot in [(0, 0), (16383, 0), (16384, 1), (len(code)-1, 1)]:
            changed = bytearray(code)
            changed[i] ^= 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, f'code slot {slot}'):
                restore_probe.check_signature(signature, changed)
        for bad in [signature[:-1], signature[:8], bytes(len(signature))]:
            with self.assertRaises(ValueError):
                restore_probe.check_signature(bad, code)
        for i in (11, 15, 19, 27, 39, 51, 55, 56, 57, 59, 67):
            bad = bytearray(signature)
            bad[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                restore_probe.check_signature(bad, code)

    def test_restore_audit_existing_tree(self):
        payload = {'sbin/launchd': b'launchd', 'usr/lib/dyld': b'dyld'}
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in payload.items()}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in payload.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            with patch.object(restore_probe, 'dependencies', side_effect=[({'usr/lib/dyld'}, 2), (set(), 1)]):
                self.assertEqual(restore_probe.audit_tree(root, expected, set()), (2, 3))
            for names, message in [({'usr/lib/absent'}, 'unlisted dependency'), (set(), 'unused files')]:
                with self.subTest(names=names), patch.object(restore_probe, 'dependencies', return_value=(names, 1)):
                    with self.assertRaisesRegex(ValueError, message):
                        restore_probe.audit_tree(root, expected, set())
            (root/'usr/lib/dyld').write_bytes(b'changed')
            with patch.object(restore_probe, 'dependencies') as deps:
                with self.assertRaisesRegex(ValueError, 'restore file set or digest mismatch'):
                    restore_probe.audit_tree(root, expected, set())
                deps.assert_not_called()

    def test_el0_trace(self):
        start = ' PC=0000000041000000 X00=0000000000000000\nPSTATE=400003c5 -Z-- EL1h\n'
        kernel = ' PC=fffffff007004000 X00=0000000000000000\nPSTATE=204003c4 --C- EL1t\n'
        user = ' PC=0000000100000450 X00=0000000000000000\nPSTATE=00000000 ---- EL0t\n'
        self.assertIsNone(qemu_md0.first_el0(start + kernel, final=True))
        self.assertIsNone(qemu_md0.first_el0(start + user[:30]))
        self.assertEqual(qemu_md0.first_el0(start + kernel + user + kernel, final=True), 0x100000450)
        for bad in ['', kernel, start + user[:30], start + user.replace('EL0t', 'EL1t'),
                    start + user[:30] + '\n' + kernel]:
            with self.assertRaises(ValueError):
                qemu_md0.first_el0(bad, final=True)

    def test_dyld_trace(self):
        trace = [('_process_signature', 300), ('_mac_proc_check_launch_constraints', 300),
                 ('EL0', 0x1009f0bf0), ('EL0', 0x100a1c594), ('_shared_region_check_np', 300),
                 ('_getpid', 300), ('_open', 300), ('_write', 300)]
        self.assertEqual(qemu_md0.verify_dyld(trace), trace[2:])
        for i in (0, 2, 3, 4, 5, 6, 7):
            with self.subTest(removed=i), self.assertRaises(ValueError):
                qemu_md0.verify_dyld(trace[:i] + trace[i+1:])
        for i in (1, 2, 3, 4, 5, 6, 7):
            broken = trace.copy()
            broken[i] = (trace[i][0], trace[i][1] + 4)
            with self.subTest(changed=i), self.assertRaises(ValueError):
                qemu_md0.verify_dyld(broken)
        with self.assertRaises(ValueError):
            qemu_md0.verify_dyld(trace[:-2] + trace[-2:][::-1])

    @unittest.skipUnless(shutil.which('qemu-system-aarch64'), 'requires ARM64 QEMU')
    def test_el0_qemu_control(self):
        # Isolated EL1 stub: ADR X0, user; MSR ELR_EL1, X0; MSR SPSR_EL1, XZR; ERET.
        # EL0 writes X0 = 42, then branches twice into a spin loop outside the trace filter.
        stub = struct.pack('<8I', 0x10000080, 0xd5184020, 0xd518401f, 0xd69f03e0,
                           0xd2800540, 0x14000001, 0x14000001, 0x14000000)
        start = qemu_md0.START
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'el0.bin').write_bytes(stub)
            trace = Path(tmp)/'el0.log'
            cmd = ['qemu-system-aarch64', '-machine', 'virt,gic-version=3', '-cpu', 'max', '-accel', 'tcg',
                   '-nodefaults', '-nic', 'none', '-display', 'none', '-serial', 'null', '-monitor', 'stdio',
                   '-device', f'loader,file=el0.bin,force-raw=on,addr={start:#x},cpu-num=0',
                   '-d', 'cpu', '-D', trace.name, '-dfilter', f'{start:#x}+28']
            marker = f'PC={start+24:016x} X00=000000000000002a'
            with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as vm:
                try:
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline and vm.poll() is None:
                        if trace.exists() and marker in trace.read_text():
                            break
                        time.sleep(0.05)
                    vm.stdin.write(b'stop\nquit\n')
                    vm.stdin.flush()
                    self.assertEqual(vm.wait(timeout=5), 0)
                finally:
                    if vm.poll() is None:
                        vm.kill()
            log = trace.read_text()
            self.assertEqual(qemu_md0.first_el0(log, final=True), start+16)
            self.assertIn(marker, log)

    def test_md0_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)/'usb'
            kernel = Path(tmp)/'fixture'
            kernel.write_bytes(fixture_kernel())
            info = dict(mode='prelinked', members=[], sha256=ci_usb.sha(kernel))
            with self.assertRaisesRegex(ValueError, 'prelinked APFS'):
                ci_usb.publish(dest, kernel, info, md0_probe=True)
            self.assertFalse(dest.exists())
            info['members'] = sorted(qemu_md0.STORAGE)
            ci_usb.publish(dest, kernel, info, md0_probe=True)
            base = dest/'EFI/UniXNU'
            menu = tomllib.loads((base/'unixnu.toml').read_text())
            self.assertEqual(menu['boot']['default'], 'probe')
            self.assertEqual(menu['boot']['timeout'], -1)
            entry = menu['entry'][1]
            self.assertTrue(entry['confirm'])
            self.assertEqual(entry['args'], 'rd=md0 offline-apfs-load=1 -v serial=3')
            disk = (base/entry['initrd']).read_bytes()
            self.assertEqual(disk, bytes(4 << 20))
            self.assertIn(hashlib.sha256(disk).hexdigest() + '  EFI/UniXNU/' + entry['initrd'],
                          (dest/'SHA256SUMS').read_text())
            meta = json.loads((dest/'build.json').read_text())
            self.assertTrue(meta['md0_probe'])
            self.assertEqual(meta['ramdisk_bytes'], len(disk))
            self.assertFalse(meta['root_volume'] or meta['boot_verified'])
            blob = (base/'Payloads/kernel.macho.adt').read_bytes()
            self.assertEqual(meta['adt_sha256'], hashlib.sha256(blob).hexdigest())
            self.assertEqual(meta['lp_sip1'], 0)
            board = decode(blob)
            self.assertEqual(board['chosen']['asmb']['lp-sip1'], bytes(4))
            self.assertEqual(board['chosen']['memory-map'], {'RAMDisk': bytes(16)})
            self.assertEqual(struct.unpack('<3Q', board['arm-io']['ranges'])[1], 0x17000000)
            guest = decode(qemu_md0.handoff(blob, 0x109808000))
            self.assertEqual(guest['chosen']['memory-map']['RAMDisk'],
                             struct.pack('<QQ', 0x109808000, len(disk)))
            self.assertEqual(struct.unpack('<3Q', guest['arm-io']['ranges'])[1], 0x08000000)
            self.assertEqual((base/'Payloads/kernel.macho.adt').read_bytes(), blob)
            staged = apfs_probe.add_static_slot(blob)
            self.assertEqual(decode(staged)['chosen']['memory-map'],
                             {'RAMDisk': bytes(16), 'TrustCache': bytes(16)})
            mapped = decode(qemu_md0.handoff(staged, 0x109808000, 128 << 20, 445664))
            self.assertEqual(mapped['chosen']['memory-map']['TrustCache'],
                             struct.pack('<QQ', 0x111808000, 445664))
            with self.assertRaises(ValueError):
                apfs_probe.add_static_slot(staged)
            with self.assertRaises(ValueError):
                qemu_md0.handoff(staged, 0x109808000)
            with self.assertRaises(ValueError):
                qemu_md0.handoff(blob, 0x109808000, cache_size=445664)

    def test_md0_trace(self):
        events = [('_native_apfs_probe_checkpoint', 0), ('_IOFindBSDRoot', 0), ('_mdevadd', 0),
                  ('_mdevlookup', 0), ('_mdevlookup returned', 3), ('_vfs_mountroot', 0),
                  ('_mdevopen', 3), ('_mdevstrategy', 0),
                  ('_buf_flags returned', 0x101), ('_buf_biodone returned', 0),
                  ('_vfs_mountroot returned', 19), ('_IOFindBSDRoot', 0)]
        qemu_md0.verify(events)
        mounted = events[:10] + [('_vfs_mountroot returned', 0), ('_IOSecureBSDRoot', 0),
                                ('_bsd_utaskbootstrap', 0), ('/sbin/launchd', 0),
                                ('_load_init_program_at_path returned', 2), ('PID 1 exec panic', 0)]
        qemu_md0.verify(mounted, apfs_probe.EMPTY)
        lookup = mounted[:-2] + [('_vn_rdwr returned', 0),
                                 ('_load_init_program_at_path returned', 8), mounted[-1]]
        qemu_md0.verify(lookup, apfs_probe.LOOKUP)
        macho = lookup[:-2] + [('_load_machfile', 100), ('_os_reason_create', (3, 1)),
                               ('_load_code_signature returned', 4), ('_load_dylinker', 200),
                               ('_namei returned', 2), ('_load_dylinker returned', 8),
                               ('_load_machfile returned', 8), ('_load_return_to_errno returned', 2),
                               ('_os_reason_create', (9, 1)), ('PID 1 SIGKILL panic', 0)]
        qemu_md0.verify(macho, apfs_probe.MACHO)
        queries = []
        for kind in (1, 2, 3):
            queries.extend([('_query_trust_cache_with_length', (kind, 20)),
                            ('_query_trust_cache_with_length returned', 56)])
        rejected = [*queries, ('_os_reason_create', (3, 1)), ('_mac_vnode_check_signature returned', 1),
                    ('_ubc_cs_blob_add returned', 1), ('_load_code_signature returned', 4)]
        restore = lookup[:-2] + [('_load_machfile', 100), *rejected, ('_load_dylinker', 200),
                                 ('_namei returned', 0), *rejected, ('_load_dylinker returned', 0),
                                 ('_load_machfile returned', 0),
                                 ('_mac_cred_check_label_update_execve returned', 1),
                                 ('_kauth_proc_label_update_execve', 300), ('_mac_cred_label_update_execve', 400),
                                 ('_mac_error_select returned', 1), ('_exec_handle_sugid returned', 0),
                                 ('_exec_resettextvp', 300),
                                 ('_process_signature', 300), ('_os_reason_create', (9, 8)), macho[-1]]
        qemu_md0.verify(restore, apfs_probe.RESTORE)
        for name, wrong in [('_query_trust_cache_with_length', (1, 19)),
                            ('_query_trust_cache_with_length returned', 0),
                            ('_mac_error_select returned', 0), ('_exec_handle_sugid returned', 1)]:
            bad = [(stage, wrong if stage == name else value) for stage, value in restore]
            with self.subTest(name=name), self.assertRaises(ValueError):
                qemu_md0.verify(bad, apfs_probe.RESTORE)
        for bad in [macho, restore[:-2] + macho[-2:],
                    restore[:-2] + [('_mac_proc_check_launch_constraints', 0)] + restore[-2:]]:
            with self.assertRaises(ValueError):
                qemu_md0.verify(bad, apfs_probe.RESTORE)
        for i in range(len(lookup)-2, len(restore)):
            with self.subTest(removed=i), self.assertRaises(ValueError):
                qemu_md0.verify(restore[:i] + restore[i+1:], apfs_probe.RESTORE)
        for bad in [mounted, lookup, macho[:-1], macho[:-1] + [mounted[-1]]]:
            with self.assertRaises(ValueError):
                qemu_md0.verify(bad, apfs_probe.MACHO)
        for event, wrong in [(('_os_reason_create', (3, 1)), (9, 1)),
                             (('_load_code_signature returned', 4), 0),
                             (('_namei returned', 2), 0),
                             (('_load_return_to_errno returned', 2), 8),
                             (('_os_reason_create', (9, 1)), (9, 2))]:
            i = macho.index(event)
            for replacement in [[], [(event[0], wrong)]]:
                with self.subTest(event=event, replacement=replacement), self.assertRaises(ValueError):
                    qemu_md0.verify(macho[:i] + replacement + macho[i+1:], apfs_probe.MACHO)
        for bad in [mounted, lookup[:-1], lookup[:-3] + lookup[-2:],
                    lookup[:-3] + [('_vn_rdwr returned', 5)] + lookup[-2:],
                    lookup[:-2] + mounted[-2:], mounted[:-1] + lookup[-3:]]:
            with self.assertRaises(ValueError):
                qemu_md0.verify(bad, apfs_probe.LOOKUP)
        for bad in [events, lookup, mounted[:-1], mounted[:-1] + [('_panic', 0)],
                    mounted[:-2] + [('_load_init_program_at_path returned', 1), mounted[-1]],
                    mounted[:10] + [('_vfs_mountroot returned', 19)] + mounted[11:]]:
            with self.assertRaises(ValueError):
                qemu_md0.verify(bad, apfs_probe.EMPTY)
        for bad in [events[:-1], events + [('_panic', 1)], events[:8] + events[9:],
                    [*events[:6], ('_mdevopen', 4), *events[7:]],
                    [*events[:8], ('_buf_flags returned', 0x100), *events[9:]],
                    [*events[:10], ('_vfs_mountroot returned', 0), events[-1]]]:
            with self.assertRaises(ValueError):
                qemu_md0.verify(bad)

    def test_apfs_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            native = path/'fixture'
            native.write_bytes(fixture_kernel() + b'Q8B v0.8 ')
            info = dict(mode='prelinked', members=sorted(qemu_md0.STORAGE), revision='a'*40,
                        sha256=ci_usb.sha(native))
            source, dest = path/'control', path/'apfs'
            ci_usb.publish(source, native, info, md0_probe=True)
            image = path/'test.img'
            with image.open('wb') as f:
                f.truncate(apfs_probe.APFS_SIZE)
            with self.assertRaisesRegex(ValueError, 'geometry'):
                apfs_probe.stage(source, dest, image)
            self.assertFalse(dest.exists())
            # This fixture tests packaging only. Integration runs use mkapfs and apfsck.
            with image.open('r+b') as f:
                f.seek(32)
                f.write(struct.pack('<4sIQ', b'NXSB', 4096, apfs_probe.APFS_SIZE // 4096))
            apfs_probe.stage(source, dest, image)
            menu = tomllib.loads((dest/'EFI/UniXNU/unixnu.toml').read_text())
            self.assertIn(apfs_probe.EMPTY.version, menu['ui']['title'])
            entry = menu['entry'][1]
            self.assertTrue(entry['confirm'])
            self.assertEqual(entry['initrd'], apfs_probe.EMPTY.path)
            self.assertFalse((dest/'EFI/UniXNU'/ci_usb.MD0_PATH).exists())
            self.assertTrue((source/'EFI/UniXNU'/ci_usb.MD0_PATH).exists())
            info = json.loads((dest/'build.json').read_text())
            self.assertEqual(info['ramdisk_sha256'], ci_usb.sha(image))
            self.assertEqual(info['sha256'], ci_usb.sha(native))
            self.assertFalse(info['userspace'] or info['boot_verified'])
            with self.assertRaises(ValueError):
                apfs_probe.stage(source, dest, image)
            lookup = path/'lookup'
            with self.assertRaisesRegex(ValueError, 'marker'):
                apfs_probe.stage(source, lookup, image, apfs_probe.LOOKUP)
            with image.open('r+b') as f:
                f.seek(4096)
                f.write(apfs_probe.MARKER)
            with self.assertRaisesRegex(ValueError, 'marker'):
                apfs_probe.stage(source, lookup, image)
            apfs_probe.stage(source, lookup, image, apfs_probe.LOOKUP)
            base = lookup/'EFI/UniXNU'
            menu = tomllib.loads((base/'unixnu.toml').read_text())
            self.assertIn('v0.9.0-beta.2 | APFS lookup | aaaaaaa', menu['ui']['title'])
            self.assertIn('errno 8', menu['entry'][1]['title'])
            self.assertEqual(menu['entry'][1]['initrd'], apfs_probe.LOOKUP.path)
            self.assertEqual(ci_usb.sha(base/apfs_probe.LOOKUP.path), ci_usb.sha(image))
            self.assertIn(apfs_probe.LOOKUP.version, (lookup/'README.txt').read_text(encoding='utf-8'))
            info = json.loads((lookup/'build.json').read_text())
            self.assertEqual(info['package_version'], apfs_probe.LOOKUP.version)
            self.assertEqual(info['ramdisk_sha256'], ci_usb.sha(image))
            self.assertEqual(info['sha256'], ci_usb.sha(native))
            self.assertFalse(info['userspace'] or info['boot_verified'])

            macho = path/'macho'
            with self.assertRaisesRegex(ValueError, 'marker'):
                apfs_probe.stage(source, macho, image, apfs_probe.MACHO)
            with image.open('r+b') as f:
                f.seek(4096)
                f.write(apfs_probe.MACHO_MARKER)
            with self.assertRaisesRegex(ValueError, 'dyld command'):
                apfs_probe.stage(source, macho, image, apfs_probe.MACHO)
            with image.open('r+b') as f:
                f.seek(8192)
                f.write(struct.pack('<4I', 0xfeedfacf, 0x100000c, 0, 2))
                f.write(struct.pack('<3I', 14, 32, 12) + b'/usr/lib/dyld\0')
            apfs_probe.stage(source, macho, image, apfs_probe.MACHO)
            menu = tomllib.loads((macho/'EFI/UniXNU/unixnu.toml').read_text())
            self.assertEqual(menu['entry'][1]['initrd'], apfs_probe.MACHO.path)
            self.assertIn('v0.9.0-beta.3 | Mach-O probe', menu['ui']['title'])
            self.assertEqual(json.loads((macho/'build.json').read_text())['ramdisk_sha256'], ci_usb.sha(image))

    def test_restore_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            native = path/'fixture'
            native.write_bytes(fixture_kernel() + b'Q8B v0.8 ')
            info = dict(mode='prelinked', members=sorted(qemu_md0.STORAGE), revision='b'*40,
                        sha256=ci_usb.sha(native))
            source, dest = path/'control', path/'usb'
            ci_usb.publish(source, native, info, md0_probe=True)
            probe = apfs_probe.RESTORE
            image = path/'test.apfs'
            with image.open('wb') as f:
                f.truncate(probe.size)
                f.seek(32)
                f.write(struct.pack('<4sIQ', b'NXSB', 4096, probe.size // 4096))
            with self.assertRaisesRegex(ValueError, 'geometry'):
                apfs_probe.stage(source, dest, image, apfs_probe.MACHO)
            # The 7z inventory and content checks run against real APFS in integration.
            with patch('apfs_probe.check_apfs', side_effect=ValueError('wrong files')):
                with self.assertRaisesRegex(ValueError, 'wrong files'):
                    apfs_probe.stage(source, dest, image, probe)
            self.assertFalse(dest.exists())
            with patch('apfs_probe.check_apfs') as check:
                apfs_probe.stage(source, dest, image, probe)
                check.assert_called_once_with(image)
            meta = json.loads((dest/'build.json').read_text())
            self.assertEqual(meta['ramdisk_bytes'], 128 << 20)
            self.assertEqual(meta['restore_manifest_sha256'], restore_probe.MANIFEST_SHA)
            self.assertFalse(meta['restore_trust_cache_loaded'] or meta['userspace'] or meta['boot_verified'])
            menu = tomllib.loads((dest/'EFI/UniXNU/unixnu.toml').read_text())
            self.assertIn('v0.9.0-beta.4 | launchd + dyld', menu['ui']['title'])
            self.assertEqual(menu['entry'][1]['initrd'], probe.path)

    def test_static_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'static.trustcache'
            path.write_bytes(b'wrong cache')
            with self.assertRaisesRegex(ValueError, 'StaticTrustCache'):
                restore_probe.static_bundle(path)
            module = struct.pack('<I16sI', 2, bytes(16), 1) + bytes(20) + bytes([2, 0, 0, 0])
            path.write_bytes(bytes(25) + module)
            expected = struct.pack('<II', 1, 8) + module
            with patch.object(restore_probe, 'STATIC_CACHE', hashlib.sha384(path.read_bytes()).hexdigest()):
                with self.assertRaisesRegex(ValueError, 'bundle'):
                    restore_probe.static_bundle(path)
                with patch.object(restore_probe, 'STATIC_SHA', hashlib.sha256(expected).hexdigest()):
                    self.assertEqual(restore_probe.static_bundle(path), expected)
            with self.assertRaisesRegex(ValueError, 'requires'):
                apfs_probe.stage(None, None, None, apfs_probe.RESTORE, static_cache=path)
            with self.assertRaisesRegex(ValueError, 'requires'):
                apfs_probe.stage(None, None, None, apfs_probe.STATIC)

    def test_loader_rejects_malformed_images(self):
        for offset,fmt,value in [(8,'I',0),(12,'I',12),(36,'I',0),(80,'Q',32768),
                                 (92,'I',1),(184,'I',0),(456,'Q',0)]:
            data = bytearray(fixture_kernel())
            struct.pack_into('<'+fmt,data,offset,value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                ci_usb.inspect_macho(data)

    def test_standalone_rebase_table(self):
        self.assertEqual(ci_usb.inspect_macho(fixture_kernel())['threaded_starts'], 1)
        for offset, value in [(32, 0x80000034), (104, 0), (144, 0), (152, 16380),
                              (1028, 0xffffffff), (1028, 16380)]:
            data = bytearray(fixture_kernel())
            struct.pack_into('<I', data, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaisesRegex(ValueError, 'CHAINED|thread'):
                ci_usb.inspect_macho(data)

    def test_candidate_and_wrong_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            kernel = path/'kernel/kernel.macho'
            source = path/'tree'/ci_usb.BOARD['kernel']['prelink']['kernel']
            for target in (kernel,source):
                target.parent.mkdir(parents=True)
                target.write_bytes(fixture_kernel())
            sha = ci_usb.sha(kernel)
            kernel.with_suffix('.json').write_text(json.dumps(dict(mode='native-only',prelink_skipped=True,
                kernelcache_kexts_added=False,candidate_sha256=sha,native_sha256=sha)))
            seal = Path(str(source)+'.crypto-hmac.json')
            seal.write_text(json.dumps(dict(kernel_sha256='wrong')))
            dest = path/'usb'
            with self.assertRaisesRegex(ValueError,'record mismatch'):
                ci_usb.stage(dest,path)
            self.assertFalse(dest.exists())
            seal.write_text(json.dumps(dict(kernel_sha256=sha)))
            ci_usb.stage(dest,path)
            for row in (dest/'SHA256SUMS').read_text().splitlines():
                digest,name = row.split('  ',1)
                self.assertEqual(digest,hashlib.sha256((dest/name).read_bytes()).hexdigest())
            adt = decode((dest/'EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes())
            self.assertNotIn('RAMDisk', adt['chosen']['memory-map'])
            self.assertFalse((dest/'EFI/UniXNU'/ci_usb.MD0_PATH).exists())
            self.assertEqual((dest/'EFI/UniXNU/unixnu.toml').read_bytes(),
                             (ci_usb.CI/'native.toml').read_bytes())
            self.assertEqual(len(adt['cpus']),1)
            self.assertEqual(adt['chosen']['kernel-ctrr-to-be-enabled'], bytes(4))
            self.assertEqual(adt['arm-io']['intc']['AAPL,phandle'], adt['arm-io']['timer']['interrupt-parent'])
            self.assertEqual(adt['arm-io']['timer']['interrupts'][24:36],struct.pack('<III',1,11,8))
            self.assertFalse(json.loads((dest/'build.json').read_text())['boot_verified'])
            with self.assertRaisesRegex(ValueError,'new USB'):
                ci_usb.stage(dest,path)
