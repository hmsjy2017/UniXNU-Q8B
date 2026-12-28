"""Compare Q8B software provider registration and its failing self-test under QEMU."""
import argparse
import json
import re
from pathlib import Path
import struct
import subprocess
import tempfile
import threading

from qemu_ignition import (AES, CRYPTO, FAMILY, WAIT, Monitor, check_layout, live_family, trace)
from qemu_md0 import KERNEL, STATIC, prepare, require, select_kit, vm_command


def state(cpu, sym):
    names = ['q8b_aes_state', 'q8b_aes_family_result', 'native_aes_kat_status', 'native_aes_registered',
             'native_aes_completed', 'native_aes_unsupported_key', 'native_aes_local_hw_key_uses']
    values = [struct.unpack('<i', cpu.memory(sym['_'+n], 4))[0] for n in names]
    print('provider', *[f'{n}={v}' for n, v in zip(names, values)], flush=True)
    return values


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


def observe(cpu, sym, text, positive, magazine, poll):
    regs = cpu.resume(sym['_process_signature'], sym['_panic'])
    values = state(cpu, sym)
    count = live_family(cpu, sym)
    print(f'Image4 IOAESAccelerator instances={count}', flush=True)
    require(values[-1] == 0, 'unexpected hardware key use')
    if positive:
        require(values[:4] == [6, 0, 1, 1] and count > 0, 'provider did not start')
    else:
        require(values[:4] == [-9, 0, 2, 0] and count == 0, 'negative control failed')
    if magazine:
        require(regs[32] == sym['_panic'] and cpu.memory(regs[0], 96).split(b'\0')[0] ==
                b'"Image4: unable to initialize magazine: %u" @%s:%d' and
                cpu.memory(regs[31], 8) == struct.pack('<Q', 7), 'expected Image4 magazine panic 7')
        print('Image4 magazine panic=7 before process_signature')
        return
    require(regs[32] == sym['_process_signature'], 'unexpected early panic')
    require(trace(cpu, sym, lambda pc: text['va'] <= pc < text['va']+text['size'],
                  poll=poll if positive else None) == regs[0], 'different process')
    require(state(cpu, sym)[-1] == 0, 'unexpected hardware key use')


def run(usb, candidate, work):
    from kc_image import Image
    from fileset_emit import prelink_info
    meta = json.loads((candidate/'build.json').read_text())
    variant = meta['provider']
    _, kc = prepare(usb, work, STATIC, candidate=candidate)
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
    log = work/'service.log'
    cmd = vm_command() + ['-monitor', 'none', '-gdb', 'stdio', '-S', '-d', 'cpu', '-D', log.name,
                          '-dfilter', ','.join(f'{pc:#x}+4' for pc in watch)]
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
        timer = threading.Timer(90, vm.kill)
        timer.start()
        try:
            observe(Monitor(vm), sym, text, variant == 'software', magazine, poll)
        finally:
            timer.cancel()
            if vm.poll() is None:
                vm.kill()
    check_events(log.read_text(), sym, call, variant == 'software', magazine)
    print('PASS  expected provider outcome', variant, 'Image4 matching:', matching)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--usb', type=Path, default=Path('out/v09/beta5/usb'))
    parser.add_argument('--kit', type=Path, required=True)
    args = parser.parse_args()
    select_kit(args.kit)
    with tempfile.TemporaryDirectory() as tmp:
        run(args.usb, args.candidate, Path(tmp))
