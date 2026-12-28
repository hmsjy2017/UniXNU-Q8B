#!/usr/bin/env python3
"""Validate the standalone Q8B build and share USB staging with local prelink."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import tempfile
import tomllib
from report import ROOT, BOARD, add_gic_phandle, root_policy

WORK = ROOT/'out/host/q8b'/BOARD['board']['os_profile']/'q8b_macos'
CI = ROOT/'ci'
LOADER = CI/'loader'
UP = Path(os.environ.get('UNIXNU', ROOT.parent/'UniXNU')).resolve()
MD0_SIZE = 4 << 20
MD0_PATH = 'Payloads/blank-md0.img'
MD0_ARGS = ['rd=md0', 'offline-apfs-load=1']

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def inspect_macho(data):
    """Check DarwinBoot's MH_EXECUTE layout and XNU's standalone rebase input."""
    require(32 <= len(data) <= 256 << 20, 'kernel size')
    magic, cpu, sub, kind, count, length = struct.unpack_from('<6I',data)
    require((magic,cpu,sub&0xffffff,kind)==(0xfeedfacf,0x100000c,2,2),'arm64e MH_EXECUTE required')
    pos, end = 32, 32+length
    require(end<=len(data) and count<=length//8, 'invalid command region')
    segments, entry = [], None
    starts = None
    for _ in range(count):
        require(pos+8<=end,'truncated command')
        cmd,n = struct.unpack_from('<II',data,pos)
        require(n>=8 and n%8==0 and pos+n<=end,'bad command size')
        require(cmd != 0x80000034, 'LC_DYLD_CHAINED_FIXUPS requires a kernel collection')
        if cmd==0x19:
            require(n>=72 and len(segments)<64,'bad LC_SEGMENT_64')
            addr,size,off,used,_,prot,sections = struct.unpack_from('<4Q3I',data,pos+24)
            require(sections<=(n-72)//80,'segment sections')
            if size:
                require(used<=size and off+used<=len(data) and addr+size<1<<64,'bad segment range')
                segments.append((addr,addr+size,used,prot))
            if data[pos+8:pos+24].rstrip(b'\0') == b'__TEXT':
                for index in range(sections):
                    section = pos + 72 + index * 80
                    name, owner, va, length, offset = struct.unpack_from('<16s16sQQI', data, section)
                    if name.rstrip(b'\0') != b'__thread_starts':
                        continue
                    require(starts is None and owner.rstrip(b'\0') == b'__TEXT',
                            'invalid __thread_starts owner or duplicate')
                    require(length >= 8 and length % 4 == 0 and
                            max(off, end) <= offset <= off + used - length and va == addr + offset - off,
                            'empty or invalid __thread_starts')
                    starts = data[offset:offset + length]
        if cmd==5:
            require(entry is None and n==288 and struct.unpack_from('<II',data,pos+8)==(6,68),'bad LC_UNIXTHREAD')
            entry, = struct.unpack_from('<Q',data,pos+272)
        pos += n
    require(pos==end and entry is not None and entry%4==0 and segments,'missing kernel entry or segments')
    segments.sort()
    require(all(a[1]<=b[0] for a,b in zip(segments,segments[1:])),'overlapping segments')
    require(any(lo<=entry<lo+used and prot&4 for lo,_,used,prot in segments),'entry outside executable file data')
    base, top = segments[0][0],segments[-1][1]
    require(base%0x4000==0 and base+(256<<20)<1<<64 and top-base<=254<<20,'kernel base or span')
    # rebase_threaded_starts skips the stride word and stops at the first sentinel.
    require(starts is not None, 'standalone XNU requires __TEXT,__thread_starts')
    heads = 0
    for (relative,) in struct.iter_unpack('<I', starts[4:]):
        if relative == 0xffffffff:
            break
        require(relative >= end and relative % 4 == 0 and
                any(lo <= base + relative <= lo + used - 8 for lo, _, used, _ in segments),
                'threaded rebase start outside kernel data')
        heads += 1
    require(heads > 0, 'no threaded rebase starts')
    return dict(entry=hex(entry),base=hex(base),span=top-base,segments=len(segments),
                threaded_starts=heads)

def prepare(dest, *, md0_probe=False):
    wanted = {'EFI/BOOT/BOOTAA64.EFI','EFI/UniXNU/Drivers/DarwinBoot.efi','EFI/UniXNU/Payloads/Q8bProbe.efi'}
    for row in (LOADER/'SHA256SUMS').read_text().splitlines():
        digest,name = row.split('  ',1)
        require(name in wanted and sha(LOADER/name)==digest, 'EFI hash mismatch '+name)
        wanted.remove(name)
        (dest/name).parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(LOADER/name,dest/name)
    require(not wanted, 'missing loader')
    menu = (CI/'native.toml').read_text()
    cfg = tomllib.loads(menu)
    ent = cfg['entry'][1]
    require(cfg['boot']['timeout']==-1 and cfg['boot']['default']=='probe' and
            ent['type']=='xnu' and ent['path']=='Payloads/kernel.macho' and ent['confirm']
            and 'initrd' not in ent and ent['args'].split()==BOARD['payload']['kernel_args'],
            'unsafe or mismatched menu')
    if md0_probe:
        # Keep the hardware report and the confirmation gate unchanged.
        title, entry_title, args = cfg['ui']['title'], ent['title'], ent['args']
        cfg['ui']['title'] += ' | md0 probe'
        ent['title'] = 'XNU CPU0 - blank md0 (mount failure expected)'
        ent['initrd'] = MD0_PATH
        ent['args'] = ' '.join([*MD0_ARGS, *BOARD['payload']['kernel_args']])
        menu = menu.replace(f'title = "{title}"', f'title = "{cfg["ui"]["title"]}"')
        menu = menu.replace(f'title = "{entry_title}"', f'title = "{ent["title"]}"')
        menu = menu.replace(f'args = "{args}"',
                            f'initrd = "{MD0_PATH}"\nargs = "{ent["args"]}"')
        require(tomllib.loads(menu) == cfg, 'unexpected md0 menu template')
        (dest/'EFI/UniXNU'/MD0_PATH).write_bytes(bytes(MD0_SIZE))
    (dest/'EFI/UniXNU/unixnu.toml').write_text(menu, newline='\n')
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        shutil.copyfile(ROOT/'evidence/q8b-cpu0.dtsi', work/'measured.dtsi')
        dtb = work/'board.dtb'
        subprocess.run(['dtc','-I','dts','-O','dtb','-i',ROOT/'soc/sc8280xp/dts','-i',work,
                        '-o',dtb,ROOT/'dts/q8b.dts'],check=True)
        profile = UP/'profiles/os'/BOARD['board']['os_profile']/'profile.toml'
        tree = dest/'EFI/UniXNU/Payloads/kernel.macho.adt'
        # An ephemeral test identity only. No board serial, account or production secret.
        seed = format(secrets.randbelow((1<<64)-1)+1,'x')
        subprocess.run([os.sys.executable,UP/'scripts/make-adt.py','--dtb',dtb,'--os-profile',profile,
                        '--board',ROOT/'board.toml','--unique-chip-id',seed,'--output',tree,
                        *(['--data-ramdisk'] if md0_probe else [])],check=True)
        add_gic_phandle(tree)
        blob = root_policy(tree.read_bytes())
        status = struct.pack('<32sI', b'kernel-ctrr-to-be-enabled', 4)
        require(blob.count(status) == 1 and status + bytes(4) in blob, 'unexpected Q8B CTRR status')
        ramdisk = struct.pack('<32sI', b'RAMDisk', 16)
        require(blob.count(ramdisk) == int(md0_probe) and
                (not md0_probe or ramdisk + bytes(16) in blob), 'unexpected RAMDisk placeholder')
        for name,value in [('darwinboot-memory-size',1<<30),('dram-base',4<<30),('dram-size',12<<30)]:
            key = name.encode().ljust(32,b'\0') + struct.pack('<I',8)
            require(blob.count(key)==1 and struct.unpack_from('<Q',blob,blob.index(key)+36)[0]==value,
                    'unexpected ADT '+name)
    print('PASS  EFI checksums, menu and CPU0 ADT')

def stage(dest,work=WORK):
    kernel = work/'kernel/kernel.macho'
    record = json.loads(kernel.with_suffix('.json').read_text())
    product = work/'tree'/BOARD['kernel']['prelink']['kernel']
    seal = json.loads(Path(str(product)+'.crypto-hmac.json').read_text())
    digest = sha(kernel)
    require(record['mode']=='native-only' and record['prelink_skipped'] is True and
            record['kernelcache_kexts_added'] is False and digest==record['candidate_sha256']
            ==record['native_sha256']==sha(product)==seal['kernel_sha256'], 'native build record mismatch')
    info = inspect_macho(kernel.read_bytes())
    info.update(sha256=digest, mode='native-only', revision=os.getenv('GITHUB_SHA','local'))
    publish(dest, kernel, info)

def publish(dest, kernel, info, *, md0_probe=False):
    require(not dest.exists(),'choose a new USB output directory')
    with tempfile.TemporaryDirectory(dir=dest.parent) as td:
        tmp = Path(td)
        if md0_probe:
            require(info['mode'] == 'prelinked' and 'com.apple.filesystems.apfs' in info['members'],
                    'md0 probe requires prelinked APFS')
            info.update(md0_probe=True, ramdisk_bytes=MD0_SIZE)
        prepare(tmp, md0_probe=md0_probe)
        shutil.copyfile(kernel,tmp/'EFI/UniXNU/Payloads/kernel.macho')
        shutil.copyfile(CI/'USB.txt',tmp/'README.txt')
        shutil.copytree(ROOT/'licenses',tmp/'licenses')
        shutil.copyfile(ROOT/'LICENSE',tmp/'LICENSE')
        require(sha(tmp/'EFI/UniXNU/Payloads/kernel.macho') == info['sha256'], 'staged kernel mismatch')
        info.update(boot_verified=False,root_volume=False,profile=BOARD['board']['os_profile'],
                    adt_sha256=sha(tmp/'EFI/UniXNU/Payloads/kernel.macho.adt'),lp_sip1=0)
        (tmp/'build.json').write_text(json.dumps(info,indent=2)+'\n')
        files = sorted(p for p in tmp.rglob('*') if p.is_file())
        (tmp/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(tmp).as_posix()}\n' for p in files))
        tmp.rename(dest)
    print('USB candidate staged',info)

if __name__=='__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check',action='store_true')
    if ap.parse_args().check:
        with tempfile.TemporaryDirectory() as td:
            prepare(Path(td))
    else:
        stage(ROOT/'out/native-usb')
