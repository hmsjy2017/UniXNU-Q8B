"""Bounded Q8B system observation, separate from the expected-outcome md0 controls."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import threading
import time

from qemu_ignition import AES, CRYPTO, FAMILY, WAIT, Monitor, REGS, check_layout, live_family
from qemu_md0 import DYLD_ENTRY, KERNEL, PAGE, STATIC, prepare, select_kit, vm_command
from ci_usb import BOARD, require, sha
from restore_probe import files

PROFILE = 'macos-27.3-26C5035r'
SERVICES = {'syslogd', 'logd', 'notifyd', 'configd', 'coreservicesd', 'recoveryosd', 'WindowServer'}
# Pinned beta.5 baseline and Actions #8 software input. Check the accessors on every run.
COLLECTION = 'ca77819ed9c3f6fe5a58ee4c3d929e810817b2d1ac4ed94af0fbb9d097879f64'
SOFTWARE_COLLECTION = '9c8fa2750636c92c44f17255d19489298031d643e591c12de33bc00aa96288d2'
FAILED_COLLECTION = 'c15091a2723129695859f33aa34a032df2f336859438c528561cd1ee954112ef'
PID, STAT, COMM = 96, 100, 1508


def check_proc_layout(kc, sym):
    # Pinned XNU bsd/kern/kern_proc.c: proc_pid returns p_pid, parentholdref
    # compares p_stat to SZOMB, and proc_name_address returns &p_comm[0].
    for name, offset, instructions in (
            ('_proc_pid', 72, (0xb9400260 | (PID // 4 << 10),)),
            ('_proc_parentholdref', 92, (0x39400208 | (STAT << 10), 0x7100151f)),
            ('_proc_name_address', 0, (0xd503245f, 0x91000000 | (COMM << 10), 0xd65f03c0))):
        data = struct.pack(f'<{len(instructions)}I', *instructions)
        require(kc.read(sym[name]+offset, len(data)) == data, 'revalidate process layout ' + name)


def arm64e(data, kind):
    require(len(data) >= 48 and struct.unpack_from('>II', data) == (0xcafebabe, 2), 'expected fat executable')
    slices = [(off, size) for cpu, sub, off, size, _ in struct.iter_unpack('>5I', data[8:48])
              if (cpu, sub) == (0x100000c, 0x80000002)]
    require(len(slices) == 1, 'expected one arm64e slice')
    start, size = slices[0]
    image = data[start:start+size]
    require(len(image) == size >= 32 and struct.unpack_from('<4I', image) ==
            (0xfeedfacf, 0x100000c, 0x80000002, kind), 'wrong Mach-O header')
    return image


def main_offset(image):
    count, length = struct.unpack_from('<II', image, 16)
    end = length + 32
    require(end <= len(image) and count <= length // 8, 'invalid load command region')
    pos = 32
    entries, texts = [], []
    for _ in range(count):
        require(pos+8 <= end, 'short command')
        cmd, size = struct.unpack_from('<II', image, pos)
        require(8 <= size <= end-pos and size % 8 == 0, 'invalid command size')
        if cmd == 0x80000028:
            require(size == 24, 'invalid LC_MAIN')
            entries.append(struct.unpack_from('<Q', image, pos+8)[0])
        if cmd == 0x19 and size >= 72 and image[pos+8:pos+24].rstrip(b'\0') == b'__TEXT':
            offset, size_on_disk, _, prot = struct.unpack_from('<QQII', image, pos+40)
            require(not offset and prot & 4 and size_on_disk <= len(image), 'invalid executable __TEXT')
            texts.append(size_on_disk)
        pos += size
    require(pos == end and len(entries) == len(texts) == 1 and end <= entries[0] <= texts[0]-16
            and entries[0] % 4 == 0, 'missing, ambiguous or invalid main entry')
    return entries[0]


def inputs(usb, tree):
    meta = json.loads((usb/'build.json').read_text(encoding='utf-8'))
    require(meta['profile'] == BOARD['board']['os_profile'] == PROFILE and
            meta['page_size'] == BOARD['arch']['page_size'] == PAGE == 16384, 'wrong system target')
    require(meta['sha256'] == COLLECTION and sha(usb/'EFI/UniXNU/Payloads/kernel.macho.adt') ==
            meta['adt_sha256'], 'revalidate kernel layout and ADT before changing builds')
    manifest = files()
    images = []
    for path, kind in [('sbin/launchd', 2), ('usr/lib/dyld', 7)]:
        data = (tree/path).read_bytes()
        require(hashlib.sha256(data).hexdigest() == manifest[path], 'unpaired executable '+path)
        images.append(arm64e(data, kind))
    return images


def read64(cpu, addr):
    return int.from_bytes(cpu.memory(addr, 8), 'little')


def processes(cpu, head, init):
    """Read the stopped guest's LIST_HEAD. Reject cycles and an unverified layout."""
    seen = set()
    rows = []
    addr = read64(cpu, head)
    while addr:
        require(addr >= 0xffff000000000000 and not addr % 8 and addr not in seen and len(rows) < 512,
                'invalid or truncated allproc')
        seen.add(addr)
        pid, state = struct.unpack('<iB', cpu.memory(addr+PID, STAT-PID+1))
        name = cpu.memory(addr+COMM, 17).split(b'\0')[0].decode('ascii', errors='replace')
        # During exec, the old init and new launchd can coexist with PID 1.
        # Identify the observed process by pointer, not by PID or name alone.
        require(pid >= 0, 'invalid PID')
        if addr == init:
            require(pid == 1 and name == 'launchd', 'PID 1 identity changed')
        rows.append(dict(pid=pid, name=name, state=state, observed_init=addr == init))
        addr = read64(cpu, addr)
    require(init in seen, 'missing init in process list')
    return rows


def capture(cpu, seconds):
    """Stop on a breakpoint or interrupt the local VM to sample a bounded run."""
    def interrupt():
        cpu.vm.stdin.write(b'\x03')
        cpu.vm.stdin.flush()

    timer = threading.Timer(seconds, interrupt)
    timer.start()
    try:
        packet = cpu.request('c')
    finally:
        timer.cancel()
        timer.join()
    require(packet.startswith(('T05', 'S05', 'T02', 'S02')), 'unexpected stop '+packet)
    return packet[1:3] == '05', REGS.unpack_from(bytes.fromhex(cpu.request('g')))


def confirm_main(cpu, regs, pc, signature):
    require(regs[32] == pc and regs[33] & 15 == 0 and cpu.memory(pc, 16) == signature,
            'main PC, EL0 or code mismatch')
    # The first instruction of this pinned slice is PACIBSP, a sequential instruction.
    require(signature[:4] == bytes.fromhex('7f2303d5'), 'revalidate first instruction')
    cpu.stop(pc, False)
    require(cpu.request('s').startswith(('T05', 'S05')), 'main single step failed')
    after = REGS.unpack_from(bytes.fromhex(cpu.request('g')))
    require(after[32] == pc+4 and after[33] & 15 == 0, 'main first instruction not completed')


def service_events(log, watch, positive):
    """Correlate the pinned AppleImage4 call, provider and PID 1 in one cold boot."""
    events = []
    for block in log.split('PC=')[1:]:
        event = watch[int(block[:16], 16)]
        regs = {int(n): int(x, 16) for n, x in re.findall(r'X(\d+)=([0-9a-f]{16})', block)}
        if event == 'wait':
            if watch.get(regs[30]) != 'returned':
                continue
            require(regs[0] and regs[1] == (1 << 64)-1, 'unexpected wait arguments')
        if event == 'returned':
            require(regs[0], 'empty service return')
        events.append(event)
        if event == 'signature':
            break
    expected = ['wait', 'provider'] + (['returned', 'uncork'] if positive else []) + ['signature']
    require(events == expected, 'unexpected Image4 sequence '+str(events))
    return events


def provider_status(cpu, sym, result):
    names = ('q8b_aes_state', 'native_aes_kat_status', 'native_aes_registered', 'native_aes_local_hw_key_uses')
    state, kat, registered, hardware = (struct.unpack('<i', cpu.memory(sym['_'+n], 4))[0] for n in names)
    expected = (6, 1, 1) if result['provider'] == 'software' else (-9, 2, 0)
    require((state, kat, registered) == expected and hardware == 0, 'unexpected provider state')
    require(result['aes_instances']['at_getpid'] == registered, 'wrong live accelerator count')
    return dict(state=state, kat=kat, registered=registered, hardware_key_uses=hardware)


def observe(cpu, sym, image4, launchd, dyld, seconds, result):
    offset = main_offset(launchd)
    cpu.stop(sym['_panic'])
    entry = cpu.resume(sym['_thread_setentrypoint'])[1]
    require(DYLD_ENTRY < entry < 1 << 48 and (entry-DYLD_ENTRY) % PAGE == 0, 'invalid dyld entry')
    proc = cpu.resume(sym['_process_signature'])[0]
    regs = cpu.resume(entry)
    require(regs[33] & 15 == 0 and cpu.memory(entry, 16) == dyld[DYLD_ENTRY:DYLD_ENTRY+16],
            'dyld entry mismatch')
    base = read64(cpu, regs[31])
    require(0 < base < (1 << 48)-len(launchd) and not base % PAGE, 'bad executable address on dyld stack')
    main = base + offset
    # The launchd header is still demand-paged at the first dyld instruction.
    pid_call = cpu.resume(sym['_getpid'])
    require(pid_call[0] == proc and cpu.memory(base, 32) == launchd[:32], 'unpaired main image or process')
    result.update(dyld_el0=True, launchd_base=hex(base), main_offset=hex(offset), main_pc=hex(main))
    head = sym['_allproc']
    result['at_getpid'] = processes(cpu, head, proc)
    result['aes_instances'] = {'at_getpid': live_family(cpu, sym)}
    if 'provider' in result and 'service_image_sha256' in result:
        result['provider_status'] = provider_status(cpu, sym, result)
    traps = {main: 'main', sym['_lck_mtx_gate_wait']: 'gate',
             sym['_abort_with_payload']: 'abort', sym['_exit1']: 'exit', sym['_panic']: 'panic'}
    if 'service_image_sha256' in result:
        traps[sym['__darwin_trap_ignition_get_blob']] = 'blob'
    for pc in traps:
        if pc != sym['_panic']:
            cpu.stop(pc)
    deadline = time.monotonic()+seconds
    while time.monotonic() < deadline:
        hit, regs = capture(cpu, max(0.01, deadline-time.monotonic()))
        if not hit:
            break
        pc = regs[32]
        event = traps[pc]
        if event == 'main':
            confirm_main(cpu, regs, main, launchd[offset:offset+16])
            result['launchd_main'] = True
        elif event == 'blob':
            cpu.stop(pc, False)
            result.update(ignition_handler_entered=True, ignition_handler_returned=False)
            traps[regs[30]] = 'blob_return'
            cpu.stop(regs[30])
            traps[sym['_IOSleep']] = 'sleep'
            cpu.stop(sym['_IOSleep'])
        elif event == 'sleep':
            cpu.stop(pc, False)
            if sym['__darwin_trap_ignition_get_blob'] <= regs[30] < sym['__darwin_trap_ignition_set_failure']:
                result['ignition_sleep_ms'] = regs[0]
        elif event == 'blob_return':
            result.update(ignition_handler_returned=True, ignition_result=regs[0] & 0xffffffff)
            cpu.stop(pc, False)
        elif event == 'gate':
            cpu.stop(pc, False)
            if image4['va'] <= regs[30] < image4['va']+image4['size']:
                result.update(image4_gate_entered=True, image4_gate_returned=False)
                result['aes_instances']['at_image4_gate'] = live_family(cpu, sym)
                traps[regs[30]] = 'gate_return'
                cpu.stop(regs[30])
            else:
                # Other kernel callers may use the same gate before AppleImage4.
                require(cpu.request('s').startswith(('T05', 'S05')), 'gate single step failed')
                cpu.stop(pc)
        elif event == 'gate_return':
            result['image4_gate_returned'] = True
            cpu.stop(pc, False)
        else:
            result['stop'] = event
            break
    result.setdefault('stop', 'sample_end')
    result['aes_instances']['at_stop'] = live_family(cpu, sym)
    if 'provider_status' in result:
        require(provider_status(cpu, sym, result) == result['provider_status'], 'provider state changed')
    result['processes'] = processes(cpu, head, proc)
    result['service_processes'] = [p for p in result['processes'] if p['pid'] > 1 and
                                   p['name'] in SERVICES and p['state'] == 2]


def run(usb, tree, seconds, candidate=None, service_image=None):
    from kc_image import Image
    launchd, dyld = inputs(usb, tree)
    result = dict(target=PROFILE, page_size=PAGE, arch='arm64e', collection=COLLECTION,
                  launchd_main=False, dyld_el0=False, sample_seconds=seconds, service_processes=[])
    with tempfile.TemporaryDirectory() as tmp:
        _, kc = prepare(usb, Path(tmp), STATIC, candidate=candidate, service_image=service_image)
        if service_image:
            # Record the actual disk bytes staged between the ADT and the static cache.
            cache_size = (usb/'EFI/UniXNU/Payloads/kernel.macho.trustcache').stat().st_size
            with (Path(tmp)/'img').open('rb') as image:
                image.seek(-cache_size-STATIC.size, 2)
                result['service_image_sha256'] = hashlib.sha256(image.read(STATIC.size)).hexdigest()
            require(result['service_image_sha256'] == sha(service_image), 'service disk staging mismatch')
        if candidate:
            meta = json.loads((candidate/'build.json').read_text())
            pins = {'software': SOFTWARE_COLLECTION}
            if service_image:
                pins['bad-kat'] = FAILED_COLLECTION
            require(meta['sha256'] == pins.get(meta['provider']) == hashlib.sha256(kc.data).hexdigest(),
                    'revalidate provider collection before system sampling')
            result.update(collection=meta['sha256'], provider=meta['provider'])
        kernel = Image(kc.data, kc.entries[KERNEL][1])
        sym = {n: addr for addr, names in kernel.symbols().items() for n in names}
        family = Image(kc.data, kc.entries[FAMILY][1])
        sym.update({n: addr for addr, names in family.symbols().items() for n in names if n in (AES, CRYPTO)})
        check_layout(kc, sym)
        check_proc_layout(kc, sym)
        module = Image(kc.data, kc.entries['com.apple.security.AppleImage4'][1])
        if service_image:
            sym.update({n: addr for addr, names in module.symbols().items() for n in names
                        if n in ('__darwin_trap_ignition_get_blob', '__darwin_trap_ignition_set_failure')})
        image4 = next(s for s in module.sections if s['name'] == '__text')
        cmd = vm_command() + ['-monitor', 'none', '-gdb', 'stdio', '-S']
        if service_image and candidate:
            # For the two pinned collections, this is the return PC of the
            # indefinite wait in kmod_expert_finalize, not the later lookup.
            names = {n: a for a, ns in module.symbols().items() for n in ns}
            watch = {sym[WAIT]: 'wait', sym['_q8b_start_software_aes']: 'provider',
                     names['_kmod_expert_finalize']+0x70: 'returned',
                     names['_kmod_expert_uncork_userspace']: 'uncork', sym['_process_signature']: 'signature'}
            log = Path(tmp)/'events.log'
            cmd += ['-d', 'cpu', '-D', log.name, '-dfilter', ','.join(f'{pc:#x}+4' for pc in watch)]
        with subprocess.Popen(cmd, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
            timeout = threading.Timer(seconds+90, vm.kill)
            timeout.start()
            try:
                observe(Monitor(vm), sym, image4, launchd, dyld, seconds, result)
            finally:
                timeout.cancel()
                if vm.poll() is None:
                    vm.kill()
        if service_image and candidate:
            result['image4_events'] = service_events(log.read_text(), watch, result['provider'] == 'software')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('usb', type=Path)
    parser.add_argument('--tree', type=Path, required=True)
    parser.add_argument('--kit', type=Path, required=True)
    parser.add_argument('--seconds', type=int, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--service-image', type=Path)
    args = parser.parse_args()
    require(1 <= args.seconds <= 300, 'sample duration must be 1..300 seconds')
    select_kit(args.kit)
    print(json.dumps(run(args.usb, args.tree, args.seconds, args.candidate, args.service_image)))
