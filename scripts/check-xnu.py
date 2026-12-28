#!/usr/bin/env python3
"""Check the active Q8B XNU patch series against a clean, pinned Apple tree."""
from pathlib import Path
import os, sys, tempfile, subprocess
root = Path(__file__).resolve().parents[1]
up = Path(os.environ.get('UNIXNU', root.parent/'UniXNU')).resolve()
sys.path.insert(0, str(up/'scripts'))
from unixnu.cli import parser
from unixnu.config import Context
from unixnu import patches, feeds, kernel, tree
revision = 'ac9718fb1af618d5ce8678d0dc6e8a58f252216f'
src = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'out/xnu-src'
ctx = Context(parser().parse_args(['status','-D',str(root),'--out',str(root/'out/host'),'--os','macos-27']))
modules = feeds.resolve(ctx)
ctx.modules = modules
with tempfile.TemporaryDirectory(dir=root/"out") as staging:
    ctx.tree = Path(staging)/"tree"
    tree.assemble(ctx, modules)
    kernel.preflight(ctx)
config = ctx.need_config()
print('16K',config['XNU_ARM64_16K_PAGES'],'bootstrap',config['XNU_CRYPTO_BOOTSTRAP'])
env = kernel.version_env(modules, ctx)
assert env["UNIXNU_XNU_COMMIT"] == revision and env["UNIXNU_XNU_ARCH"] == "arm64e"
assert kernel.xnu_env(ctx)["XNU_ARM64_16K_PAGES"] == "1"
assert config["XNU_CRYPTO_BOOTSTRAP"] == "source"
assert ctx.board["kernel"]["prelink"]["kernel"].endswith(".unstripped")
queue = patches.plan(ctx, modules)
with tempfile.TemporaryDirectory(dir=root/'out') as temp:
    def git(*args):
        subprocess.run(['git',*args],cwd=temp,check=True)
    git('clone','--quiet','--shared','--no-checkout',str(src),'.')
    git('checkout','--quiet','--detach',revision)
    for patch in queue:
        git('apply',str(patch))
    if "sheng_pmgr_run(" in Path(temp,"bsd/kern/bsd_init.c").read_text():
        raise RuntimeError("unexpected SHENG hook")
    start = Path(temp,"osfmk/arm64/start.s").read_text()
    snippet = start.split("// Q8B_COLD_ENTRY_BEGIN",1)[1].split("// Q8B_COLD_ENTRY_END",1)[0]
    subprocess.run(["clang","--target=arm64e-apple-darwin","-x","assembler","-c","-","-o","marker.o"], cwd=temp, input=snippet, text=True, check=True)
    print("PASS  isolated cold-entry marker assembly, no SHENG PMGR call")
    print(f'PASS  {len(queue)} patches applied to XNU {revision}')
