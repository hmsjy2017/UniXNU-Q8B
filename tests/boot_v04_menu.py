"""Only exercise the 0.4 menu in QEMU. Use the v0.3 lab receiver instead of XNU."""
import sys,tempfile,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from ci_usb import ROOT,prepare
with tempfile.TemporaryDirectory(dir=ROOT/'out') as tmp:
    work=Path(tmp)
    prepare(work)
    body=(ROOT/'out/v03/usb/EFI/UniXNU/Payloads/check.macho').read_bytes()
    assert body.count(b'q8b-test-v3\0')==1 and b'LAB PASS' in body
    # The menu passes native boot arguments. Patch only the test receiver's expected string.
    assert len(b'q8b-test-v3')==len(b'-v serial=3')
    (work/'EFI/UniXNU/Payloads/kernel.macho').write_bytes(body.replace(b'q8b-test-v3\0',b'-v serial=3\0'))
    subprocess.run([sys.executable,ROOT/'tests/boot_v02.py',work],check=True)
