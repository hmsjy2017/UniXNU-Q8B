"""Test the same Mach-O body with synthetic boot_args at both Q8B high banks.

Use QEMU virt with sparse guest memory. No board MMIO, no firmware, no disk.
Firmware handoff is tested separately by boot_v02.py.
"""
from pathlib import Path
from struct import pack, pack_into, unpack_from

import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT/'out/v02/usb'
PAYLOAD = (Path(sys.argv[1]).resolve() if len(sys.argv)>1 else DEFAULT)/'EFI/UniXNU/Payloads'
IMAGE = (PAYLOAD/'check.macho').read_bytes()
ADT = (PAYLOAD/'check.macho.adt').read_bytes()
SIZE = 1 << 30
FB = 0xc6200000
W, H = 1920, 1080
VIRT = unpack_from('<Q', IMAGE, 32+24)[0]
ENTRY = unpack_from('<Q', IMAGE, 32+72+272)[0] - VIRT
assert len(IMAGE) == 0x20000 and ENTRY == 4096

def run(base, bad=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'out') as d:
        tmp = Path(d)
        # Force an EL1 entry with the boot argument pointer in x0.
        (tmp/'start.S').write_text(f""".text
.global _start
_start:
    msr daifset, #15
    ldr x0, ={base+0x20000}
    ldr x1, ={base+ENTRY}
    br x1
""")
        subprocess.run(['clang','--target=aarch64-none-elf','-c','start.S','-o','start.o'],cwd=d,check=True)
        subprocess.run(['ld.lld','--oformat=binary','-Ttext=0','start.o','-o','start.bin'],cwd=d,check=True)
        tree = bytearray(ADT)
        for name, value in [(b'dram-base',base),(b'dram-size',SIZE)]:
            key = name.ljust(32,b'\0')+pack('<I',8)
            assert tree.count(key)==1
            pack_into('<Q',tree,tree.index(key)+36,value)
        args = pack('<II4Q6QIIQI',0x20002,0,VIRT,base,SIZE,base+0x28000,FB,1,4*W,W,H,32,0,0,
                    VIRT+0x24000,len(tree))+b'q8b-test-v2\0'
        if bad:
            pack_into('<Q',tree,tree.index(key)+36,SIZE//2)
        (tmp/'img').write_bytes(IMAGE+args.ljust(16384,b'\0')+tree)
        cmd=['qemu-system-aarch64','-machine','virt,gic-version=3,memory-backend=guest','-object',f'memory-backend-ram,id=guest,size={base},reserve=off','-cpu','max','-accel','tcg',
             '-m',str(base>>30)+'G','-nodefaults','-display','none','-nic','none','-serial','null',
             '-monitor','stdio','-device','loader,file=start.bin,force-raw=on,addr=0x50000000,cpu-num=0',
             '-device',f'loader,file=img,force-raw=on,addr={base:#x}']
        with subprocess.Popen(cmd,cwd=d,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL) as p:
            try:
                for i in range(30):
                    time.sleep(.25)
                    if p.poll() is not None: raise RuntimeError('QEMU failed')
                    # Read one line of the status text in the framebuffer.
                    row = 3 if bad else 10
                    color = 0xffFF7979 if bad else 0xffFFCF66
                    addr = FB+(6+16*row)*4*W*4
                    dump = tmp/f'line{i}'
                    p.stdin.write(f'pmemsave {addr:#x} {4*W*48} {dump.name}\n'.encode())
                    p.stdin.flush()
                    time.sleep(.12)
                    if dump.exists() and dump.read_bytes().count(pack('<I',color))>500:
                        print(f'PASS {base:#x}: '+('bad ADT rejected at step 03' if bad else 'reached LAB PASS after 16K and PAC'))
                        return
                raise RuntimeError(f'missing status line for {base:#x}')
            finally:
                p.terminate()
                p.wait(timeout=10)
if __name__=='__main__':
    (ROOT/'out').mkdir(exist_ok=True)
    run(0x100000000)
    run(0x800000000)
    run(0x100000000,True)
