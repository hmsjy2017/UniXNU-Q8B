"""Observe beta.5 PID 1 through the Image4 ignition wait on a private QEMU stdio pipe."""
import argparse
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import threading

from qemu_md0 import KERNEL, PAGE, STATIC, prepare, require, select_kit, vm_command

MATCH = '__ZN9IOService15serviceMatchingEPKcP12OSDictionary'
WAIT = '__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy'
OID = b'security.mac.img4.ignition_blob'
REGS = struct.Struct('<33QI')  # x0..x30, SP, PC, PSTATE
CARRY = 1 << 29
FAMILY = 'com.apple.iokit.IOCryptoAcceleratorFamily'
SERVICE = '__ZN9IOService10gMetaClassE'
CRYPTO = '__ZN19IOCryptoAccelerator10gMetaClassE'
AES = '__ZN16IOAESAccelerator10gMetaClassE'


READ_LIMIT = 1536  # Hex replies fit the QEMU remote packet buffer.


class Monitor:
    """Minimal QEMU remote protocol for CPU stops and reads. No guest writes or listening sockets."""
    def __init__(self, vm):
        self.vm = vm
        require(self.request('?').startswith(('T05', 'S05')), 'expected stopped QEMU')

    def request(self, command):
        data = command.encode('ascii')
        self.vm.stdin.write(b'$' + data + b'#' + b'%02x' % (sum(data) % 256))
        self.vm.stdin.flush()
        stream = self.vm.stdout
        require(stream.read(2) == b'+$', 'QEMU stopped responding or timed out')
        reply = bytearray()
        # Consume buffered chunks up to the delimiter. A short error packet
        # must still be readable when a large memory request fails.
        while True:
            chunk = stream.peek(1)
            end = chunk.find(b'#')
            count = len(chunk) if end < 0 else end
            require(chunk and len(reply)+count <= 16384, 'invalid QEMU packet')
            reply.extend(stream.read(count))
            if end >= 0:
                stream.read(1)
                break
        require(int(stream.read(2), 16) == sum(reply) % 256, 'QEMU packet checksum mismatch')
        self.vm.stdin.write(b'+')
        self.vm.stdin.flush()
        return reply.decode('ascii')

    def memory(self, addr, size):
        require(0 < size <= READ_LIMIT, 'unexpected read size')
        reply = self.request(f'm{addr:x},{size:x}')
        require(len(reply) == size * 2, 'incomplete QEMU memory read')
        data = bytes.fromhex(reply)
        require(len(data) == size, 'invalid QEMU memory data')
        return data

    def stop(self, pc, enable=True):
        cmd = 'Z1' if enable else 'z1'
        require(self.request(f'{cmd},{pc:x},4') == 'OK', 'QEMU breakpoint failed')

    def resume(self, *pcs):
        for pc in pcs:
            self.stop(pc)
        require(self.request('c').startswith(('T05', 'S05')), 'unexpected QEMU stop')
        regs = REGS.unpack_from(bytes.fromhex(self.request('g')))
        for pc in pcs:
            self.stop(pc, False)
        require(regs[32] in pcs, f'unexpected execution at {regs[32]:#x}')
        return regs


def saved_state(data):
    # XNU osfmk/mach/arm/thread_status.h: arm_state_hdr_t precedes arm_saved_state64.
    require(len(data) == 8 + REGS.size and struct.unpack_from('<I', data)[0] == 21,
            'expected ARM_SAVED_STATE64')
    regs = REGS.unpack_from(data, 8)
    require(regs[33] & 15 == 0 and 0 < regs[32] < 1 << 48 and not regs[32] % 4, 'bad EL0 return PC')
    return regs


def result(regs, pc):
    require(regs[32] == pc and regs[33] & 15 == 0, 'missing EL0 syscall return')
    return ('errno' if regs[33] & CARRY else 'result'), regs[0]


def service_wait(log, symbols, kc, image4, proc, returns):
    """Correlate serviceMatching, its returned dictionary and the wait in one boot."""
    match_lr = dictionary = wait_lr = io = signature = None
    for block in log.split('PC=')[1:]:
        pc = int(block[:16], 16)
        regs = {int(n): int(x, 16) for n, x in re.findall(r'X(\d+)=([0-9a-f]{16})', block)}
        require({0, 1, 30} <= regs.keys(), 'incomplete IOService register dump')
        if pc == symbols[MATCH] and regs[30] in returns and image4(regs[30]) and kc.read(regs[0], 17) == b'IOAESAccelerator\0':
            require(match_lr is None, 'ambiguous Image4 match')
            match_lr = regs[30]
        elif pc == match_lr:
            dictionary = regs[0]
        elif pc == symbols[WAIT] and image4(regs[30]) and regs[0] == dictionary and dictionary:
            require(regs[30] == match_lr + 12 and regs[1] == (1 << 64)-1, 'expected indefinite IOService wait')
            wait_lr = regs[30]
        elif pc == wait_lr:
            raise ValueError('Image4 service wait returned, investigate new progress')
        elif pc == symbols['_mdevstrategy'] and io is None:
            require(wait_lr, 'md0 I/O before AppleImage4 service wait')
            io = regs[0]
        elif pc == symbols['_process_signature']:
            require(io and signature is None, 'missing md0 I/O or ambiguous signature')
            signature = regs[0]
    require(proc and proc == signature, 'syscalls not paired with process_signature')
    return io


def check_layout(kc, symbols):
    # Verify the offsets of the live OSMetaClass fields against this kernel's accessors.
    for method, code in {
        '13getSuperClass': '5f2403d5 000840f9 c0035fd6',
        '12getClassSize': '5f2403d5 002040b9 c0035fd6',
        '16getInstanceCount': '5f2403d5 002440b9 c0035fd6',
        '7getKext': '5f2403d5 080440f9 680000b4 000540f9 c0035fd6',
    }.items():
        expected = bytes.fromhex(code)
        pc = symbols[f'__ZNK11OSMetaClass{method}Ev']
        require(kc.read(pc, len(expected)) == expected, 'revalidate OSMetaClass ' + method)


def live_family(cpu, symbols):
    """Sample the parent chain and instance counters while the guest is stopped."""
    owners = []
    for name, parent, expected in [(SERVICE, None, 0x88), (CRYPTO, SERVICE, 0x88), (AES, CRYPTO, 0x120)]:
        reserved, superclass, _, size, count = struct.unpack('<QQQII', cpu.memory(symbols[name]+8, 32))
        require(size == expected, 'unexpected class size for ' + name)
        if parent is None:
            require(count > 0, 'missing IOService positive control')
            continue
        require(superclass == symbols[parent] and reserved, 'wrong superclass or missing class data')
        owner, = struct.unpack('<Q', cpu.memory(reserved+8, 8))
        require(owner, 'class has no owning kext')
        owners.append(owner)
    require(owners[0] == owners[1], 'different accelerator family owners')
    return count


def trace(cpu, symbols, image4, *, poll=None):
    cpu.stop(symbols['_panic'])
    proc = None
    mib = None
    opened = []
    console = bytearray()
    pid = shared = None
    for index in range(96):
        entry = cpu.resume(symbols['_unix_syscall'])
        if proc is None:
            proc = entry[2]
        require(proc and entry[2] == proc, 'syscall from a different process')
        a = saved_state(cpu.memory(entry[0], 8 + REGS.size))
        number, pc = a[16], a[32]
        detail = ''
        if number == 5:
            raw = cpu.memory(a[0], min(128, PAGE-a[0] % PAGE))
            require(b'\0' in raw, 'unterminated open path')
            path = raw.split(b'\0')[0].decode('ascii')
            require(path in ('/dev/null', '/dev/console'), f'unexpected open path {path!r}')
            detail = f' path={path}'
        elif number == 4:
            require(a[0] == 3 and 0 < a[2] <= 128, 'unexpected console write')
            data = cpu.memory(a[1], a[2])
            detail = f' fd=3 bytes={a[2]}'
        elif number == 202:
            require(1 <= a[1] <= 12, 'invalid sysctl name length')
            request = cpu.memory(a[0], a[1]*4)
            if mib is not None:
                require(request == mib and a[2] and not a[4], 'wrong ignition sysctl read')
                print('sysctl read=security.mac.img4.ignition_blob')
                require(shared == ('errno', 12) and pid == ('result', 1), 'unexpected shared region or PID')
                require(opened == [('/dev/null', i) for i in range(3)] + [('/dev/console', 3)],
                        'wrong console setup')
                require(console.startswith(b'Darwin Ignition Sequence Version') and
                        b'libignition: 1:' in console, 'missing ignition console output')
                if poll:
                    for _ in range(3):
                        sleep = cpu.resume(poll, pc, symbols['_lck_mtx_gate_wait'])
                        require(sleep[32] == poll and sleep[0] == 1 and
                                cpu.memory(sleep[22]+16, 1) == b'\0', 'unexpected readiness poll')
                        require(cpu.request('s').startswith(('T05', 'S05')), 'poll single step failed')
                    print('Image4 ignition=readiness_poll sleeps=3')
                    return proc
                gate = cpu.resume(symbols['_lck_mtx_gate_wait'], pc)
                require(gate[32] != pc and image4(gate[30]) and gate[1], 'expected AppleImage4 gate wait')
                inner = cpu.resume(symbols['_gate_wait'], pc)
                require(inner[32] != pc and inner[0] == gate[1], 'gate wait mismatch')
                print('Image4 ignition=gate_wait')
                count = live_family(cpu, symbols)
                print(f'Image4 IOAESAccelerator instances={count}')
                require(count == 0, 'accelerator instance present, recheck service matching')
                return proc
            lookup = request == struct.pack('<II', 0, 3) and a[5] == len(OID) and cpu.memory(a[4], a[5]) == OID
        returned = cpu.resume(pc)
        kind, value = result(returned, pc)
        if index == 0:
            print(f'EL0 pc={pc:#x}')
        print(f'syscall {number}{detail} {kind}={value}', flush=True)
        if number == 294:
            shared = kind, value
        elif number == 20:
            pid = kind, value
        elif number == 5:
            require(kind == 'result', 'open failed')
            opened.append((path, value))
        elif number == 4:
            require(kind == 'result' and value == len(data), 'console write failed or short')
            console.extend(data)
        elif number == 202 and lookup:
            require((kind, value) == ('result', 0) and cpu.memory(a[3], 8) == struct.pack('<Q', 16),
                    'ignition name lookup failed')
            mib = cpu.memory(a[2], 16)
    raise ValueError('ignition sysctl not reached within 96 calls')


def run(usb, work):
    from kc_image import Image, scan
    _, kc = prepare(usb, work, STATIC)
    kernel = Image(kc.data, kc.entries[KERNEL][1])
    symbols = {n: addr for addr, names in kernel.symbols().items() for n in names}
    family = Image(kc.data, kc.entries[FAMILY][1])
    symbols.update({n: addr for addr, names in family.symbols().items() for n in names if n in (AES, CRYPTO)})
    check_layout(kc, symbols)
    module = Image(kc.data, kc.entries['com.apple.security.AppleImage4'][1])
    text = next(s for s in module.sections if s['name'] == '__text')

    def image4(pc):
        return text['va'] <= pc < text['va'] + text['size']

    calls, refs, _ = scan(kc.read(text['va'], text['size']), text['va'])
    sites = {pc for pc, _, link in calls if link}
    # The current Image4 build loads the class name two instructions before
    # calling serviceMatching, then calls waitForMatchingService three instructions later.
    returns = {pc+12 for pc, addr, kind in refs if kind == 'add' and pc+8 in sites and
               pc+20 in sites and module.cstring(addr) == 'IOAESAccelerator'}
    require(returns, 'missing Image4 accelerator call sites')
    watch = returns | {pc+12 for pc in returns} | {
        symbols[MATCH], symbols[WAIT], symbols['_mdevstrategy'], symbols['_process_signature']}
    log = work/'service.log'
    cmd = vm_command() + ['-monitor', 'none', '-gdb', 'stdio', '-S', '-d', 'cpu', '-D', log.name,
                          '-dfilter', ','.join(f'{pc:#x}+4' for pc in sorted(watch))]
    # Print the early CPU events before the syscall trace, preserving partial logs on failure.
    events = StringIO()
    try:
        with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
            timer = threading.Timer(90, vm.kill)
            timer.start()
            try:
                with redirect_stdout(events):
                    proc = trace(Monitor(vm), symbols, image4)
            finally:
                timer.cancel()
                if vm.poll() is None:
                    vm.kill()
        io = service_wait(log.read_text(), symbols, kc, image4, proc, returns)
        print('Image4 service=IOAESAccelerator timeout=UINT64_MAX')
        print(f'_mdevstrategy x0={io:#x}')
    finally:
        print(events.getvalue(), end='')
    print('PASS  PID 1 wrote Darwin Ignition output and entered the AppleImage4 gate wait')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('usb', type=Path)
    parser.add_argument('--kit', type=Path, required=True)
    args = parser.parse_args()
    select_kit(args.kit)
    with tempfile.TemporaryDirectory() as tmp:
        run(args.usb, Path(tmp))
