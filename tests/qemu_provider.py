"""Compare Q8B software provider registration and its failing self-test under QEMU."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess
import tempfile
import threading

from qemu_ignition import (AES, CRYPTO, FAMILY, WAIT, READ_LIMIT, Monitor, check_layout, live_family, trace)
from qemu_md0 import (IMAGE4, KERNEL, PA, PAGE, STATIC, WINDOW, align, prepare, require,
                      select_kit, vm_command)
from collection import BASE, header
from report import decode, root_policy
from restore_probe import STATIC_SHA
from apfs_probe import IMAGE4_DISK
from ci_usb import BOARD, MD0_ARGS


def entry_blocks(cpu, address, length):
    """Stream a validated physical range without writing guest data to disk."""
    for offset in range(0, length, READ_LIMIT):
        count = min(READ_LIMIT, length-offset)
        block = cpu.memory(address+offset, count)
        require(len(block) == count, 'short entry read')
        yield block


def entry_digest(cpu, address, length):
    digest = hashlib.sha256()
    for block in entry_blocks(cpu, address, length):
        digest.update(block)
    return digest.hexdigest()


def mapped_kernel(data, meta):
    # Independently reconstruct the direct loader's segment layout. Include
    # virtual gaps and zero-fill up to boot_args, not unmapped file padding.
    entry, segments, *_ = header(data, 0, 12)
    span = segments[-1][0] + segments[-1][1] - BASE
    require(span == meta['span'] and entry == int(meta['entry'], 16)
            and hashlib.sha256(data).hexdigest() == meta['sha256'], 'kernel input mismatch')
    digest = hashlib.sha256()
    offset = 0
    for va, _, start, used, _ in segments:
        digest.update(bytes(va - BASE - offset))
        digest.update(memoryview(data)[start:start+used])
        offset = va - BASE + used
    digest.update(bytes(align(span)-offset))
    return digest.hexdigest()


def check_entry(cpu, meta, image, expected_kernel):
    """Read the QEMU direct boot inputs at XNU entry, before the first instruction."""
    entry = PA + int(meta['entry'], 16) - BASE
    args_pa = align(PA + meta['span'])
    tree_pa = args_pa + PAGE
    require(PA <= entry < args_pa and tree_pa + PAGE < PA + WINDOW, 'invalid kernel layout')
    regs = cpu.resume(entry)
    require(regs[0] == args_pa, 'unexpected boot_args pointer')
    args = cpu.memory(args_pa, 1152)
    require(len(args) == 1152, 'short boot_args')
    command = ' '.join(MD0_ARGS + BOARD['payload']['kernel_args']).encode('ascii')
    require(args[40:96] == struct.pack('<6QII', 0xc6200000, 1, 7680, 1920, 1080, 32, 0, 0)
            and args[108:1136] == (command+b'\0').ljust(1028, b'\0')
            and args[1136:] == struct.pack('<QQ', 0, WINDOW), 'unexpected boot_args contents')
    revision, pad, base, phys, window, top = struct.unpack_from('<II4Q', args)
    tree_va, size = struct.unpack_from('<QI', args, 96)
    require((revision, pad, base, phys, window) == (0x20002, 0, BASE, PA, WINDOW)
            and tree_va == BASE + tree_pa - PA and 0 < size <= PAGE,
            'unexpected boot_args ADT mapping')

    tree = b''.join(entry_blocks(cpu, tree_pa, size))
    image.seek(tree_pa - PA)
    require(len(tree) == size and tree == image.read(size), 'relocated ADT readback mismatch')
    chosen = decode(root_policy(tree))['chosen']
    disk_pa = align(tree_pa + size)
    cache_pa = align(disk_pa + STATIC.size)
    # These controls all use the same pinned 26C5035r v2 static cache.
    cache_size = 445664
    require(STATIC.size == IMAGE4.size and top == align(cache_pa + cache_size)
            and top <= PA + WINDOW and chosen['memory-map'] == {
                'RAMDisk': struct.pack('<QQ', disk_pa, STATIC.size),
                'TrustCache': struct.pack('<QQ', cache_pa, cache_size)},
            'unexpected entry memory map')
    digest = entry_digest(cpu, cache_pa, cache_size)
    require(digest == STATIC_SHA, 'entry static trust cache mismatch')
    disk = entry_digest(cpu, disk_pa, STATIC.size)
    require(disk == IMAGE4_DISK, 'entry md0 mismatch')
    kernel = entry_digest(cpu, PA, args_pa-PA)
    require(kernel == expected_kernel, 'entry mapped kernel mismatch')
    print('Image4 entry_kernel_sha256='+kernel, flush=True)
    print('Image4 entry_args_sha256='+hashlib.sha256(args).hexdigest(), flush=True)
    print('Image4 entry_md0_sha256='+disk, flush=True)
    print('Image4 entry_adt_sha256='+hashlib.sha256(tree).hexdigest(), flush=True)
    print('Image4 entry_cache_sha256='+digest, flush=True)


def state(cpu, sym):
    status = ('q8b_aes_state', 'q8b_aes_family_result', 'native_aes_kat_status', 'native_aes_registered')
    counters = ('completed', 'unsupported_key', 'local_hw_key_uses', 'nonce_key_uses', 'bad_requests')
    values = {n: struct.unpack('<i', cpu.memory(sym['_'+n], 4))[0] for n in status}
    for name in counters:
        key = 'native_aes_'+name
        values[key] = struct.unpack('<I', cpu.memory(sym['_'+key], 4))[0]
    print('provider', *[f'{n}={v}' for n, v in values.items()], flush=True)
    # These four unmodified controls stop before any device-key request.
    for name in counters[1:]:
        require(values['native_aes_'+name] == 0, 'unexpected SoftwareAES counter: '+name)
    return tuple(values[n] for n in status)


def wait_site(kc):
    from kc_image import Image, scan
    module = Image(kc.data, kc.entries['com.apple.security.AppleImage4'][1])
    text = next(s for s in module.sections if s['name'] == '__text')
    calls, refs, _ = scan(kc.read(text['va'], text['size']), text['va'])
    sites = {pc for pc, _, link in calls if link}
    # Distinguish the indefinite wait from the second site's immediate lookup.
    waits = [pc+20 for pc, addr, kind in refs if kind == 'add' and pc+8 in sites and pc+20 in sites
             and module.cstring(addr) == 'IOAESAccelerator' and kc.read(pc+16, 4) == bytes.fromhex('01008092')]
    require(len(waits) == 1, 'ambiguous accelerator wait')
    return waits[0], text


def check_events(log, sym, call, positive, magazine=False):
    events = []
    for block in log.split('PC=')[1:]:
        pc = int(block[:16], 16)
        regs = {int(n): int(x, 16) for n, x in re.findall(r'X(\d+)=([0-9a-f]{16})', block)}
        if pc == sym[WAIT] and regs[30] == call+4:
            require(regs[0] and regs[1] == (1 << 64)-1, 'wrong wait arguments')
            events.append('wait')
        elif pc == sym['_q8b_start_software_aes']:
            events.append('hook')
        elif pc == call+4:
            require(regs[0], 'empty service')
            events.append('returned')
        elif pc == sym['_process_signature']:
            events.append('signature')
        elif pc == sym.get('image4_start'):
            events.append('Image4::start')
        elif pc in (sym.get('storage_result'), sym.get('manifest_result')):
            require(regs[0] == 7, 'Image4 storage or manifest result changed')
            events.append('storage=7' if pc == sym['storage_result'] else 'boot-manifest-hash=7')
        elif pc == sym.get('complete'):
            raise ValueError('Image4 completion observed, re-evaluate control')
    print('Image4 service=IOAESAccelerator timeout=UINT64_MAX', *events)
    expected = ['wait', 'hook'] + (['returned'] if positive else [])
    expected += ['Image4::start', 'storage=7', 'boot-manifest-hash=7'] if magazine else ['signature']
    require(events == expected, 'unexpected service wait sequence')


INIT_STOPS = ('_load_init_program', '_load_init_program_at_path')


def root_sites(kc, sym):
    # Pinned Q8B 26C5035r call sites. The platform call returns IOReturn,
    # IOSecureBSDRoot itself is void. Observe the ramdisk branch separately.
    secure = sym['_IOSecureBSDRoot'] + 0xb8
    bsd = sym['_bsd_init']
    require(kc.read(secure-4, 8) == bytes.fromhex('10093fd7f40300aa') and
            kc.read(bsd+0xa2c, 48) == bytes.fromhex(
                '4bfdff97600100374611049420010037a00240f961068d528100b072'
                '020080d203008052e40313aa8e69f697000a0035'), 'revalidate root policy call sites')
    for offset, name in [(0xa2c, '_bsd_rooted_ramdisk'), (0xa34, '_imageboot_desired'), (0xa54, '_VNOP_IOCTL')]:
        target = bsd + offset
        require(kc.read(target, 4) == struct.pack('<I', 0x94000000 | (((sym[name]-target)//4) & 0x3ffffff)),
                'unexpected root call to '+name)
    return {secure: 'SecureRootName', bsd+0xa30: 'ramdisk', bsd+0xa38: 'imageboot',
            bsd+0xa58: 'rootauth_result', bsd+0xa5c: 'root_branch_end'}


def check_root_path(log, sites):
    events = []
    for block in log.split('PC=')[1:]:
        name = sites.get(int(block[:16], 16))
        if name is None:
            continue
        reg = re.search(r'X00=([0-9a-f]{16})', block)
        require(reg, 'missing root policy register')
        events.append((name, int(reg[1], 16) & 0xffffffff))
    print('Image4 root_path=' + ','.join(f'{name}:{v:#x}' for name, v in events), flush=True)
    require(events == [('SecureRootName', 0xe00002c7), ('ramdisk', 1), ('root_branch_end', 1)],
            'unexpected md0 root authentication path')


def check_handoff(log, watch, magazine):
    """Compare the first Image4 lookup with the init-program boundary."""
    order = []
    for block in log.split('PC=')[1:]:
        name = watch.get(int(block[:16], 16))
        if name is None:
            continue
        if name == 'mount_return':
            reg = re.search(r'X00=([0-9a-f]{16})', block)
            require(reg and int(reg[1], 16) == 0, 'expected successful root mount')
        order.append(name)
    print('Image4 handoff_order=' + ','.join(order), flush=True)
    expected = ['mount', 'mount_return', 'IOSecureBSDRoot', 'bsd_utaskbootstrap']
    # The recovery kernel tries two paths. Only the second names /sbin/launchd.
    expected += (['Image4_start', 'manifest_lookup'] if magazine else
                 ['load_init_program', 'load_init_program_at_path', 'load_init_program_at_path'])
    require(order == expected, 'unexpected mount, init or Image4 order')


NVRAM_GET = '__ZNK9IODTNVRAM11getPropertyEPKc'
NODE_GET = '__ZL18kernelspaceGetNodeP15IORegistryEntryPKcPvPm'
MAGAZINE_KEY = b'40A0DDD2-77F8-4392-B4A3-1E7304206516:krn.zine'


def input_sites(kc, methods):
    """Pin the return sites to the actual 26C5035r instructions before sampling."""
    sites = {}
    for name, method, offset, pair in (
            ('nvram_cast', '_storageInit', 0x50, '310c009488bb0090'),
            ('command_result', '_storageInit', 0x80, '3bd2ff9760010034'),
            ('mutation_flag', '_storageInit', 0xf4, '49213f39e80300f9'),
            ('nvram_value', '_storageRead', 0x4c, '10093fd7000400b4'),
            ('chosen_value', NODE_GET, 0x4c, '10093fd7e00200b4'),
            ('magazine_result', '_magazineInit', 0x29c, 'e00315aafd7b4ba9')):
        pc = methods[method]+offset
        require(kc.read(pc-4, 8) == bytes.fromhex(pair), 'revalidate Image4 '+name)
        sites[name] = pc
    return sites


def trace_inputs(cpu, sym):
    """Observe the missing-input control without reading any NVRAM contents."""
    def at(name):
        regs = cpu.resume(sym[name], sym['_panic'], sym['_process_signature'],
                          sym['complete'], sym['_storageWrite'], *(sym[n] for n in INIT_STOPS))
        require(regs[32] == sym[name], 'unexpected stop before '+name)
        return regs

    def key(addr, expected):
        require(cpu.memory(addr, len(expected)+1) == expected+b'\0', 'unexpected Image4 key')

    nvram = at('nvram_cast')[0]
    require(nvram, 'no IODTNVRAM service')
    command = at('_darwinExpertGetChosen')
    key(command[0], b'boot-command')
    require(command[30] == sym['command_result'] and at('command_result')[0] == 7,
            'unexpected boot-command lookup')
    require(at('mutation_flag')[8] == 0, 'expected immutable Image4 storage')
    print('Image4 IODTNVRAM=present boot-command=7 mutable=0', flush=True)

    at('magazine_read')
    read = at('_storageRead')
    require(read[30] == sym['storage_result'], 'unexpected magazine read caller')
    key(read[0], MAGAZINE_KEY)
    get = at(NVRAM_GET)
    require(get[0] == nvram and get[1] == read[0] and get[30] == sym['nvram_value'],
            'unrelated NVRAM lookup')
    require(at('nvram_value')[0] == 0 and at('storage_result')[0] == 7, 'changed NVRAM result')
    print('Image4 krn.zine=null storage=7', flush=True)

    require(at('_image4DeviceGetBootManifestHash')[30] == sym['manifest_result'],
            'unexpected manifest caller')
    chosen = at('_darwinExpertGetChosen')
    key(chosen[0], b'boot-manifest-hash')
    node = at(NODE_GET)
    require(node[0] and node[1] == chosen[0] and node[30] == chosen[30], 'unrelated chosen lookup')
    require(at('chosen_value')[0] == 0 and at('manifest_result')[0] == 7 and
            at('magazine_result')[0] == 7, 'changed manifest or magazine result')
    print('Image4 chosen=present boot-manifest-hash=null manifest=7 magazine=7', flush=True)


def check_panic_site(cpu, sp):
    # Darwin arm64 variadic arguments occupy 8-byte slots. Only read the
    # filename after checking the panic format in observe().
    code, filename, line = struct.unpack('<I4xQI4x', cpu.memory(sp, 24))
    require(code == 7 and line == 45 and cpu.memory(filename, 10) == b'IOKit.cpp\0',
            'expected Image4 magazine 7 at IOKit.cpp:45')
    print(f'Image4 panic_site=IOKit.cpp:{line}')


def observe(cpu, sym, text, positive, magazine, poll):
    if magazine:
        trace_inputs(cpu, sym)
    guards = [sym[n] for n in INIT_STOPS] if magazine else []
    regs = cpu.resume(sym['_process_signature'], sym['_panic'], sym['complete'], sym['_storageWrite'], *guards)
    csr, = struct.unpack('<I', cpu.memory(sym['_csr_config'], 4))
    print(f'Image4 csr_config={csr}', flush=True)
    require(not (csr & (1 << 11)), 'CSR allows unauthenticated root')
    values = state(cpu, sym)
    count = live_family(cpu, sym)
    print(f'Image4 IOAESAccelerator instances={count}', flush=True)
    if positive:
        require(values == (6, 0, 1, 1) and count > 0, 'provider did not start')
    else:
        require(values == (-9, 0, 2, 0) and count == 0, 'negative control failed')
    if magazine:
        require(regs[32] == sym['_panic'] and cpu.memory(regs[0], 96).split(b'\0')[0] ==
                b'"Image4: unable to initialize magazine: %u" @%s:%d' and
                cpu.memory(regs[31], 8) == struct.pack('<Q', 7), 'expected Image4 magazine panic 7')
        check_panic_site(cpu, regs[31])
        print('Image4 magazine panic=7 before process_signature')
        return
    require(regs[32] == sym['_process_signature'], 'unexpected early panic')
    require(trace(cpu, sym, lambda pc: text['va'] <= pc < text['va']+text['size'],
                  poll=poll if positive else None) == regs[0], 'different process')
    require(state(cpu, sym) == values, 'provider state changed')


def run(usb, candidate, work, *, bind_md0=False):
    from kc_image import Image
    from fileset_emit import prelink_info
    meta = json.loads(((candidate or usb)/'build.json').read_text())
    variant = meta['provider']
    checkpoints, kc = prepare(usb, work, STATIC if candidate else IMAGE4,
                              candidate=candidate, bind_md0=bind_md0)
    expected_kernel = mapped_kernel(kc.data, meta)
    entries = prelink_info(kc)[1]['_PrelinkInfoDictionary']
    service_metadata = next(e for e in entries if e['CFBundleIdentifier'] == 'com.apple.security.Image4')
    matching = 'Image4' in service_metadata.get('IOKitPersonalities', {})
    require(matching == meta.get('image4_service', False), 'Image4 metadata mismatch')
    magazine = variant == 'software' and matching
    kernel = Image(kc.data, kc.entries[KERNEL][1])
    sym = {n: a for a, names in kernel.symbols().items() for n in names}
    family = Image(kc.data, kc.entries[FAMILY][1])
    sym.update({n: a for a, names in family.symbols().items() for n in names if n in (AES, CRYPTO)})
    check_layout(kc, sym)
    call, text = wait_site(kc)
    watch = [sym[WAIT], sym['_q8b_start_software_aes'], call+4, sym['_process_signature']]
    apple = Image(kc.data, kc.entries['com.apple.security.AppleImage4'][1])
    service = Image(kc.data, kc.entries['com.apple.security.Image4'][1])
    methods = {n: a for m in (apple, service) for a, names in m.symbols().items() for n in names}
    poll = methods['__darwin_trap_ignition_get_blob']+0x128
    require(kc.read(poll-16, 24) == bytes.fromhex('c842009108c1bf388800003720008052076d0094fbffff17'),
            'revalidate 26C5035r readiness poll')
    sym.update(image4_start=methods['__ZN6Image45startEP9IOService'],
               complete=methods['_image4_kernel_v2_complete'])
    watch += [sym['image4_start'], sym['complete']]
    for key, offset, method in [('storage_result', 0xac, '_storageRead'),
                                ('manifest_result', 0x20c, '_image4DeviceGetBootManifestHash')]:
        pc = methods['_magazineInit']+offset
        require(kc.read(pc-4, 4) == struct.pack('<I', 0x94000000 | (((methods[method]-pc+4)//4) & 0x3ffffff)),
                'unexpected call to '+method)
        sym[key] = pc
        watch.append(pc)
    for name in ('_storageWrite', '_storageRead', '_darwinExpertGetChosen', NODE_GET,
                 '_image4DeviceGetBootManifestHash'):
        sym[name] = methods[name]
    if magazine:
        sym.update(input_sites(kc, methods), magazine_read=sym['storage_result']-4)
    handoff = {sym[name]: name[1:] for name in ('_IOSecureBSDRoot', '_bsd_utaskbootstrap', *INIT_STOPS)}
    handoff.update({sym['_vfs_mountroot']: 'mount', sym['image4_start']: 'Image4_start',
                    sym['_image4DeviceGetBootManifestHash']: 'manifest_lookup'})
    handoff.update({pc: 'mount_return' for pc, name in checkpoints.items() if name == '_vfs_mountroot returned'})
    roots = root_sites(kc, sym)
    watch = sorted(set(watch).union(handoff, roots))
    log = work/'service.log'
    cmd = vm_command() + ['-monitor', 'none', '-gdb', 'stdio', '-S', '-d', 'cpu', '-D', log.name,
                          '-dfilter', ','.join(f'{pc:#x}+4' for pc in watch)]
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        timer = threading.Timer(90, vm.kill)
        timer.start()
        try:
            cpu = Monitor(vm)
            with (work/'img').open('rb') as image:
                check_entry(cpu, meta, image, expected_kernel)
            observe(cpu, sym, text, variant == 'software', magazine, poll)
        finally:
            timer.cancel()
            if vm.poll() is None:
                vm.kill()
    trace_log = log.read_text()
    check_root_path(trace_log, roots)
    check_handoff(trace_log, handoff, magazine)
    check_events(trace_log, sym, call, variant == 'software', magazine)
    print('PASS  expected provider outcome', variant, 'Image4 matching:', matching)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('candidate', nargs='?', type=Path)
    mode.add_argument('--board', action='store_true', help='boot the staged beta.6 payloads as supplied')
    parser.add_argument('--bind-md0', action='store_true', help='compare original beta.6 with only ADT volume selectors updated in memory')
    parser.add_argument('--usb', type=Path, default=Path('out/v09/beta5/usb'))
    parser.add_argument('--kit', type=Path, required=True)
    args = parser.parse_args()
    select_kit(args.kit)
    with tempfile.TemporaryDirectory() as tmp:
        run(args.usb, args.candidate, Path(tmp), bind_md0=args.bind_md0)
