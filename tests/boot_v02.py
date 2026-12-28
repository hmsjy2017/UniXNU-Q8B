"""Boot the unmodified v0.2 files, exercise menu confirmation, capture GOP via QMP."""
import os, sys, time, json, subprocess, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
usb = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'out/v02/usb'
(root/'out').mkdir(exist_ok=True)
work = Path(tempfile.mkdtemp(prefix='screen.',dir=root/'out'))
print(work, flush=True)
log = work/'serial.log'
img = work/'fat.img'
subprocess.run(['mkfs.fat','-F','32','-C',img,'65536'],check=True)
subprocess.run(['mcopy','-i',img,'-s',usb/'EFI','::/'],check=True)
# Local QMP pipes keep the test headless, with no listening socket.
os.mkfifo(work/'control.in')
os.mkfifo(work/'control.out')
tx = os.open(work/'control.in',os.O_RDWR)
rx = os.open(work/'control.out',os.O_RDWR)
cmd = ['qemu-system-aarch64','-machine','virt,gic-version=3','-cpu','max','-accel','tcg','-m','2304',
       '-bios',os.environ.get('QEMU_EFI','/usr/share/qemu-efi-aarch64/QEMU_EFI.fd'),
       '-nodefaults','-nic','none','-display','none','-device','ramfb','-serial','stdio',
       '-monitor','none','-chardev',f'pipe,id=ctrl,path={work}/control','-mon','chardev=ctrl,mode=control','-no-reboot',
       '-drive','if=none,file=fat.img,format=raw,id=u','-device','virtio-blk-pci,drive=u']
def waitfor(msg):
    for _ in range(600):
        if msg in log.read_bytes():return
        if proc.poll() is not None:break
        time.sleep(.1)
    raise RuntimeError(log.read_bytes()[-800:])
def send(s):
    proc.stdin.write(s)
    proc.stdin.flush()
def qmp(command,**kwargs):
    sender.write(json.dumps({'execute':command,'arguments':kwargs}).encode()+b'\n')
    sender.flush()
    while True:
        msg=json.loads(f.readline())
        if 'error' in msg:raise RuntimeError(msg)
        if 'return' in msg:return msg['return']
with log.open('wb') as stream, subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=stream,cwd=work) as proc:
    try:
        waitfor(b'menu: shown')
        import signal
        signal.alarm(30)
        sender=os.fdopen(tx,'wb')
        f=os.fdopen(rx,'rb')
        f.readline()
        qmp('qmp_capabilities')
        time.sleep(0.5)
        send(b'2')
        waitfor(b'Q8B only.')
        time.sleep(1.2)
        send(b'\r')
        waitfor(b'exiting boot services')
        time.sleep(5)
        qmp('screendump',filename='result.ppm')
        img=(work/'result.ppm').read_bytes()
        magic, dims, color, pixels=img.split(b'\n',3)
        assert magic==b'P6' and color==b'255'
        w,h=map(int,dims.split())
        zoom=max(1,min(w//340,h//254))
        virt_irq = '--virt-irq' in sys.argv
        rows = [(3,'52e8aa'), (6,'52e8aa'), (7,'52e8aa')]
        rows += ([(r,'52e8aa') for r in (9,10,11,12)] if virt_irq else [(10,'ffcf66')])
        for row, rgb in rows:
            pos=(6+row*16)*zoom*w*3
            assert pixels[pos:pos+12*zoom*w*3].count(bytes.fromhex(rgb))>100, row
        print('PASS AArch64 EFI menu, confirmation, handoff, GOP status rows', rows)
        print(log.read_text(errors='replace')[-600:])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
