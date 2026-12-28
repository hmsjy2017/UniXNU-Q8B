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
""" + panic + "}\n"


if __name__ == '__main__':
    tree = Path(sys.argv[1]).resolve()
    subprocess.run(['clang', '--target=arm64e-apple-darwin', '-ffreestanding',
                    '-Wall', '-Wextra', '-Werror', '-I', tree/'osfmk',
                    '-x', 'c', '-c', '-', '-o', 'screen.o'],
                   cwd=tree, input=fragment(tree), text=True, check=True)
    print('PASS  arm64e Q8B display, panic hook and trust cache checks')
