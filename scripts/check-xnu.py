#!/usr/bin/env python3
"""Check the active Q8B XNU patch series against a clean, pinned Apple tree."""
from pathlib import Path
import os, sys, tempfile, subprocess
import q8b_armcpu
import prelink
root = Path(__file__).resolve().parents[1]
up = Path(os.environ.get('UNIXNU', root.parent/'UniXNU')).resolve()
sys.path.insert(0, str(up/'scripts'))
from unixnu.cli import parser
from unixnu.config import Context
from unixnu import patches, feeds, kernel, tree
revision = 'ac9718fb1af618d5ce8678d0dc6e8a58f252216f'
src = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'out/xnu-src'
with tempfile.TemporaryDirectory(dir=root/"out") as staging:
    local = Path(staging)/'ArmCpu'
    local.mkdir()
    override = q8b_armcpu.prepare(up,local)
    args = ['status','-D',str(root),'--out',str(root/'out/host'),'--os','macos-27','--local-module',override]
    ctx = Context(parser().parse_args(args))
    modules = feeds.resolve(ctx)
    ctx.modules = modules
    ctx.tree = Path(staging)/"tree"
    tree.assemble(ctx, modules)
    kernel.preflight(ctx)
    if not (ctx.tree/'drivers/ArmCpu/ArmCpu.cpp').samefile(local/'ArmCpu.cpp'):
        raise RuntimeError("ArmCpu override not selected")
config = ctx.need_config()
print('16K',config['XNU_ARM64_16K_PAGES'],'bootstrap',config['XNU_CRYPTO_BOOTSTRAP'])
env = kernel.version_env(modules, ctx)
assert env["UNIXNU_XNU_COMMIT"] == revision and env["UNIXNU_XNU_ARCH"] == "arm64e"
assert kernel.xnu_env(ctx)["XNU_ARM64_16K_PAGES"] == "1"
assert kernel.xnu_env(ctx)["XNU_KERNEL_CHAINED_FIXUPS"] == "0"
assert config["XNU_CRYPTO_BOOTSTRAP"] == "source"
assert ctx.board["kernel"]["prelink"]["kernel"].endswith(".unstripped")
prelink.select_kit(up/'kits/XnuPrelink')
assert prelink.spec()['kernel'].endswith('.unstripped.noctf')
from unixnu.config import parse_config
pre = parse_config((root/'configs/q8b_prelink_defconfig').read_text())
assert pre['XNU_ARM64_16K_PAGES'] and pre['XNU_KERNEL_CHAINED_FIXUPS']
assert pre['XNU_CRYPTO_BOOTSTRAP'] == 'prelinked' and pre['XNU_TRUST_CACHE_RUNTIME']
queue = patches.plan(ctx, modules)
assert any(Path(p).name == "arm64e-threaded-starts.patch" for p in queue)
with tempfile.TemporaryDirectory(dir=root/'out') as temp:
    def git(*args):
        subprocess.run(['git',*args],cwd=temp,check=True)
    git('clone','--quiet','--shared','--no-checkout',str(src),'.')
    git('checkout','--quiet','--detach',revision)
    for patch in queue:
        git('apply',str(patch))
    if "sheng_pmgr_run(" in Path(temp,"bsd/kern/bsd_init.c").read_text():
        raise RuntimeError("unexpected SHENG hook")
    assert 'unixnu_kernel_stack_shift = __builtin_ctzll(kernel_stack_mask)' in Path(temp,'osfmk/kern/stack.c').read_text()
    assert '_NativePrelinkEarlySecurityInit' in Path(temp,'libkern/c++/OSKext.cpp').read_text()
    # Exercise the actual feature guards without requiring the Xcode kernel headers.
    # Keep original declarations and call sites, discarding only includes in these excerpts.
    def region(name, begin, end):
        text = Path(temp,name).read_text()
        start = text.index(begin)
        return text[start:text.index(end,start)]
    sections = [
        region('bsd/kern/kern_exit.c','exit(proc_t p, struct exit_args','thread_exception_return();'),
        region('bsd/vfs/vfs_syscalls.c','#if XNU_TARGET_OS_OSX && defined(XNU_OWNER_ROOT_TRUST)', 'int\nopen_dprotected_np('),
        region('security/mac_vfs.c','#if defined(XNU_TARGET_OS_OSX)', '/* XNU_TARGET_OS_OSX */'),
    ]
    for filename, checks in [('security/mac_vfs.c',['vnode_check_access','vnode_check_open','vnode_check_readdir']),
                             ('security/mac_file.c',['file_check_mmap'])]:
        data = Path(temp,filename).read_text()
        for name in checks:
            end = data.index('MAC_CHECK('+name+',')
            sections.append(data[data.rindex('#if',0,end):data.index(';',end)+1])
    fragment = '\n'.join(line for block in sections for line in block.splitlines() if not line.startswith('#include'))
    result = subprocess.run(['clang','-E','-P','-x','c','-DXNU_TARGET_OS_OSX=1','-'],input=fragment,
                            capture_output=True,text=True,check=True).stdout
    for name in ('native_exit_trace','native_owner_root_accepted','native_owner_root_mount_device',
                 'native_gpu_addon_stage','native_macos_gpu_bundle_vnode_allowed','MAC_CHECK_SKIP_SANDBOX'):
        if name in result:
            raise RuntimeError('Q8B still references '+name)
    if result.count('MAC_CHECK(')!=4 or 'openat_dprotected_internal(' not in result:
        raise RuntimeError('missing standard access checks')
    print('PASS  Q8B native-only guards and ArmCpu override (11 optional symbols)')
    start = Path(temp,"osfmk/arm64/start.s").read_text()
    snippet = start.split("// Q8B_COLD_ENTRY_BEGIN",1)[1].split("// Q8B_COLD_ENTRY_END",1)[0]
    mapping = start.split("// Q8B_GOP_MAP_BEGIN",1)[1].split("// Q8B_GOP_MAP_END",1)[0]
    # The isolated assembly check has no generated assym.h or XNU symbol macros.
    mapping = mapping.replace("PGBYTES", "16384").replace("BOOTSTRAP_TABLE_BYTES", "131072")
    snippet += mapping.replace("EXT(q8b_boot_row)", "_q8b_boot_row")
    subprocess.run(["clang","--target=arm64e-apple-darwin","-x","assembler","-c","-","-o","marker.o"], cwd=temp, input=snippet, text=True, check=True)
    print("PASS  isolated cold-entry marker assembly, no SHENG PMGR call")
    subprocess.run([sys.executable, root/'tests/screen.py', temp], check=True)
    print(f'PASS  {len(queue)} patches applied to XNU {revision}')
