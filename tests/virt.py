"""Build a freestanding QEMU virt Mach-O test receiver in a temporary directory."""
import subprocess
import sys
from pathlib import Path
from struct import pack
from fixture import fixture
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import report

out = Path(sys.argv[1])
report.generate(report.parse(fixture()), out, True, '1')
tree = (out/'kernel.macho.adt').read_bytes()
offsets = []
for prop in ('dram-base', 'dram-size'):
    key = prop.encode().ljust(32, b'\0') + pack('<I', 8)
    assert tree.count(key) == 1
    offsets.append('-D' + prop.upper().replace('-', '_') + '_OFFSET=' + str(tree.index(key)+36))
subprocess.run(['clang', *offsets, '--target=aarch64-none-elf', '-c', 'tests/virt.S', '-o', out/'virt.o'], check=True)
subprocess.run(['ld.lld', '--oformat=binary', '-Ttext=0', out/'virt.o', '-o', out/'virt.bin'], check=True)
code = (out/'virt.bin').read_bytes()
base = 0xfffffe0008000000
header = pack('<8I', 0xfeedfacf, 0x100000c, 2, 2, 2, 72+288, 0, 0)
segment = pack('<II16s4Q4I', 0x19, 72, b'__TEXT', base, 16384, 0, 16384, 5, 5, 0, 0)
thread = pack('<4I', 5, 288, 6, 68) + bytes(256) + pack('<QQ', base+4096, 0)
(out/'kernel.macho').write_bytes(((header+segment+thread).ljust(4096, b'\0')+code).ljust(16384, b'\0'))
config = (report.ROOT/'Q8bPkg/unixnu.toml').read_text().split('[[entry]]')[0]
(out/'unixnu.toml').write_text(config + '''[[entry]]
id = "probe"
title = "QEMU-only Mach-O ABI test"
type = "xnu"
path = "Payloads/kernel.macho"
''')
