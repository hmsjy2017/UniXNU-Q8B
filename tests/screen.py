"""Compile the patched Q8B display and panic hooks without an Xcode kernel SDK."""
from pathlib import Path
import subprocess
import sys


def fragment(tree):
    console = (tree/'osfmk/console/video_console.c').read_text()
    debug = (tree/'osfmk/kern/debug.c').read_text()
    arm = (tree/'osfmk/arm/arm_init.c').read_text()
    sequence = ['q8b_boot_row = 0;', 'arm_vm_init(xmaxmem, args);',
                'PE_create_console();', 'q8b_console_start();']
    positions = [arm.index(step) for step in sequence]
    assert positions == sorted(positions)
    bsd = (tree/'bsd/kern/bsd_init.c').read_text()
    for stage, call in [('bsd_init', 'boot_progress_stage("bsd_init enter");'),
                        ('bsd_autoconf', 'bsd_autoconf();'),
                        ('IOFindBSDRoot', 'err = IOFindBSDRoot('),
                        ('vfs_mountroot', 'boot_progress_stage("vfs_mountroot enter");')]:
        marker = f'q8b_log(Q8B_STAGE, "{stage} enter");'
        assert bsd.count(marker) == 1 and bsd.split(marker)[1].lstrip().startswith(call)
    root = bsd.split('err = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &rootdev, &flags);')[1]
    end = 'q8b_log(Q8B_ROOT, q8b_root);'
    root = root[:root.index(end) + len(end)]
    iokit = (tree/'iokit/bsddev/IOKitBSDInit.cpp').read_text()
    wait = iokit.split('q8b_log(Q8B_STAGE, "IOFindBSDRoot waitForService");')[1].lstrip()
    assert wait.startswith('service = IOService::waitForService( matching, &t );')
    assert wait.split(';', 1)[1].lstrip().startswith('q8b_log(Q8B_STAGE, service ?')
    mount = bsd.split('if (0 == (err = vfs_mountroot())) {')[1].split("rootdevice[0] =")[0]
    assert 'BSD root: %.64s' in root and 'IOFindBSDRoot error=' in root
    assert mount.index('authentication pending') < mount.index('break;') < mount.index('failed errno=')
    trust = (tree/'bsd/kern/kern_trustcache.c').read_text()
    variants = trust.split('trust_cache_runtime_init(void)\n{')[1:]
    assert len(variants) == 3
    for block in variants:
        block = block.split('\n}', 1)[0]
        assert block.index('q8b_log(Q8B_IMAGE4') < block.index('if (img4if == NULL)')
        assert block.index('q8b_log(Q8B_AMFI') < block.index('if (amfi == NULL)')
        assert 'amfi->TrustCache.version < 2' in block
        assert 'panic("image4 interface not available")' in block
        assert 'panic("amfi interface not available")' in block
    display = console.split('/* Q8B_DISPLAY_BEGIN */')[1].split('/* Q8B_DISPLAY_END */')[0]
    panic = debug.split('/* Q8B_PANIC_BEGIN */')[1].split('/* Q8B_PANIC_END */')[0]
    return """
#include <kern/boot_progress.h>
#include <stdarg.h>
#include "console/iso_font.c"
static uintptr_t lastVideoVirt, lastVideoMapSize;
static struct {
    uintptr_t v_physaddr, v_baseaddr;
    unsigned v_width, v_height, v_depth, v_rowbytes, v_rotate;
} vinfo;
""" + display + """
extern int vsnprintf(char *, __SIZE_TYPE__, const char *, va_list);
void test_panic(const char *panic_format_str, va_list *panic_args)
{
""" + panic + """
}
extern int snprintf(char *, __SIZE_TYPE__, const char *, ...) __attribute__((format(printf, 3, 4)));
void test_root(int err, const char *rootdevice)
{
""" + root + """
}
void test_mount(int err)
{
    do {
        if (!err) {
""" + mount + """
    } while (0);
}
"""


if __name__ == '__main__':
    tree = Path(sys.argv[1]).resolve()
    subprocess.run(['clang', '--target=arm64e-apple-darwin', '-ffreestanding',
                    '-Wall', '-Wextra', '-Werror', '-I', tree/'osfmk',
                    '-x', 'c', '-c', '-', '-o', 'screen.o'],
                   cwd=tree, input=fragment(tree), text=True, check=True)
    print('PASS  arm64e Q8B display, panic hook and trust cache checks')
