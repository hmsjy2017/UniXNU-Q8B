"""Materialize a private, patched ArmCpu module from the pinned upstream gitlink."""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REV = '3c8744fc103254033712706f8c45d31d4e386a72'
PATCH = ROOT/'patches/armcpu/q8b-cpu0.patch'
OPTIONAL = (
    'arm64_platform_idle_enter_hook', 'arm64_platform_idle_resume_hook',
    'arm64_platform_sleep_hook', 'native_external_display_active',
    'native_legacy_panel_off', 'sheng_sched_has_active_gpu_render', 'sheng_system_sleeping',
)

def prepare(upstream, target):
    src = upstream/'drivers/ArmCpu'
    actual = subprocess.check_output(['git','-C',src,'rev-parse','HEAD'],text=True).strip()
    if actual != REV:
        raise RuntimeError(f'Expected ArmCpu {REV}, got {actual}')
    # Export only tracked files. Never edit the checkout shared by other boards.
    archive = subprocess.check_output(['git','-C',src,'archive','--format=tar',REV])
    subprocess.run(['tar','-xf','-'],input=archive,cwd=target,check=True)
    subprocess.run(['patch','-p1','-F','0','-s','-i',PATCH],cwd=target,
                   stdout=subprocess.PIPE,check=True)
    source = (target/'ArmCpu.cpp').read_text()
    for symbol in OPTIONAL:
        if any(symbol in line.partition('//')[0] for line in source.splitlines()):
            raise RuntimeError('Q8B ArmCpu still references '+symbol)
    if 'kVirtualTimerPpi = 27;' not in source or '!prepareGic ()' not in source:
        raise RuntimeError('ArmCpu GIC or timer setup missing')
    return 'driver:ArmCpu='+str(target.resolve())

if __name__ == '__main__':
    out = ROOT/'out'
    out.mkdir(exist_ok=True)
    # Keep the private copy available for the build tree symlink and post-build inspection.
    target = Path(tempfile.mkdtemp(prefix='q8b-armcpu-',dir=out))
    print(prepare(Path(os.environ.get('UNIXNU', ROOT.parent/'UniXNU')).resolve(),target))
