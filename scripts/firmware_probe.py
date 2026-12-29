"""Build and boot a standalone, read-only UEFI inventory before packaging."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

from image4_probe import archive

MU = '6500085b307d2ff2b3631d58a53a48e6719a3a32'
HEADERS = 'out/mu-6500085'
EFI = 'EFI/BOOT/BOOTAA64.EFI'
TITLE = 'Q8B | Firmware trust probe v1 | read only'
END = 'Q8B PROBE END | Take a photo. Press a key to return.'
FLAGS = ('SecureBoot', 'SetupMode', 'AuditMode', 'DeployedMode')
PROTOCOLS = ('SCM', 'QSEECom', 'KMS', 'TCG2')


def parse(text):
    text = re.sub(r'\x1b\[[0-9;=?]*[A-Za-z]', '', text).replace('\r', '')
    if text.count(TITLE) != 1 or text.count(END) != 1:
        raise ValueError('missing or duplicate firmware report')
    lines = text[text.index(TITLE):].strip().splitlines()
    if (len(lines) != 16 or lines[0] != TITLE or lines[1] or lines[7:9] != ['', 'UEFI protocols before ExitBootServices']
            or lines[13:] != ['', 'Image4 authorization and nonce service unverified.', END]):
        raise ValueError('unexpected firmware report layout or conclusion')
    report = {}
    for name, row in zip(('FirmwareRevision', *FLAGS, *PROTOCOLS), lines[2:7]+lines[9:13], strict=True):
        key, _, value = row.partition(' = ')
        if name == 'FirmwareRevision':
            valid = re.fullmatch('0x[0-9a-f]{8}', value)
        elif name in FLAGS:
            valid = value in ('0', '1', 'missing', 'unknown')
        else:
            valid = value in ('present', 'absent', 'unknown')
        if key != name or not valid:
            raise ValueError('invalid firmware field '+name)
        report[name] = value
    return report


def check_pe(data):
    if len(data) < 64 or data[:2] != b'MZ':
        raise ValueError('missing DOS header')
    pe = struct.unpack_from('<I', data, 60)[0]
    opt = pe+24
    if pe < 64 or len(data) < opt+128 or data[pe:pe+6] != b'PE\0\0\x64\xaa':
        raise ValueError('expected ARM64 PE')
    size = struct.unpack_from('<H', data, pe+20)[0]
    if (size < 128 or len(data) < opt+size or struct.unpack_from('<H', data, opt)[0] != 0x20b
            or struct.unpack_from('<H', data, opt+68)[0] != 10 or any(data[opt+120:opt+128])):
        raise ValueError('expected standalone PE32+ EFI application')


def build(root, folder):
    def git(*args):
        return subprocess.check_output(['git', '-C', HEADERS, *args], cwd=root, text=True).strip()

    if (git('rev-parse', 'HEAD') != MU or
            git('status', '--porcelain', '--ignored', '--', 'MdePkg/Include')):
        raise ValueError('expected clean Mu headers at '+MU)
    prefix = ['wsl.exe', '-d', 'Debian', '--exec'] if os.name == 'nt' else []
    include = HEADERS+'/MdePkg/Include'
    dest = folder.relative_to(root).as_posix()
    flags = ['-fshort-wchar', '-ffreestanding', '-fno-stack-protector', '-Oz',
             '-Wall', '-Wextra', '-Werror', '-isystem', include, '-isystem', include+'/AArch64']
    obj = dest+'/probe.obj'
    app = folder/'usb'/EFI
    app.parent.mkdir(parents=True)
    subprocess.run(prefix+['clang', '-target', 'aarch64-pc-windows-msvc', *flags,
                           '-c', 'Q8bPkg/Q8bTrust.c', '-o', obj], cwd=root, check=True)
    subprocess.run(prefix+['lld-link', '/machine:arm64', '/nodefaultlib', '/entry:ProbeMain',
                           '/subsystem:efi_application', '/timestamp:0', '/base:0',
                           '/out:'+dest+'/usb/'+EFI, obj], cwd=root, check=True)
    check_pe(app.read_bytes())
    return hashlib.sha256(app.read_bytes()).hexdigest()


def firmware_args(folder, bios, variables):
    if not variables:
        return ['-bios', str(bios)]
    # Only a fresh copy of the AAVMF template may receive writes from QEMU.
    shutil.copyfile(variables, folder/'vars.fd')
    return ['-drive', 'if=pflash,format=raw,readonly=on,file='+bios.as_posix().replace(',', ',,'),
            '-drive', 'if=pflash,format=raw,file=vars.fd']


def boot(folder):
    qemu = shutil.which('qemu-system-aarch64')
    if not qemu:
        raise ValueError('missing qemu-system-aarch64')
    default = (Path(qemu).parent/'share/edk2-aarch64-code.fd' if os.name == 'nt'
               else Path('/usr/share/qemu-efi-aarch64/QEMU_EFI.fd'))
    bios = Path(os.environ.get('QEMU_EFI', default)).resolve(strict=True)
    log = folder/'firmware.log'
    variables = os.environ.get('QEMU_EFI_VARS')
    cmd = [qemu, '-machine', 'virt,gic-version=3', '-cpu', 'max', '-accel', 'tcg', '-m', '1024',
           '-device', 'virtio-rng-pci', '-nodefaults', '-display', 'none', '-serial', 'file:firmware.log',
           '-nic', 'none', '-no-reboot', '-monitor', 'none',
           '-drive', 'if=none,file=fat:usb,format=raw,readonly=on,id=disk',
           '-device', 'virtio-blk-pci,drive=disk']
    cmd.extend(firmware_args(folder, bios, variables))
    # The probe waits for user input. A timeout alone never counts as success.
    try:
        return run_vm(folder, cmd, log)
    finally:
        if variables:
            (folder/'vars.fd').unlink(missing_ok=True)


def run_vm(folder, cmd, log):
    with subprocess.Popen(cmd, cwd=folder, stdin=subprocess.DEVNULL) as vm:
        try:
            deadline = time.monotonic()+60
            while vm.poll() is None and time.monotonic() < deadline:
                if log.exists() and (END+'\r\n').encode() in log.read_bytes():
                    break
                time.sleep(.2)
            else:
                raise ValueError('QEMU stopped or timed out, see '+str(log))
        finally:
            if vm.poll() is None:
                vm.kill()
    return parse(log.read_text(errors='replace'))


def run(root, folder, git):
    folder.mkdir(parents=True)
    try:
        digest = build(root, folder)
    except subprocess.CalledProcessError as exc:
        raise ValueError('firmware build failed: '+str(exc)) from exc
    observation = boot(folder)
    usb = folder/'usb'
    note = (root/'ci/FirmwareProbe.txt').read_bytes()
    (usb/'README.txt').write_bytes(note)
    (usb/'SHA256SUMS').write_bytes(
        f'{digest}  {EFI}\n{hashlib.sha256(note).hexdigest()}  README.txt\n'.encode())
    package = folder/'Q8B-FirmwareProbe-v1-USB.zip'
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        checksum = archive(usb, Path(tmp)/package.name)
        (Path(tmp)/package.name).rename(package)
    report = dict(schema_version=1, git=git, mu=MU, qemu=observation, hardware_verified=False,
                  image4_authorization='unverified', nonce_service='unverified',
                  efi_sha256=digest, archive=package.relative_to(root).as_posix(), sha256=checksum)
    (folder/'firmware.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return report
