// QEMU-only fallbacks: NativeRamBlock persistence hooks are absent without ShengUfs.
.text
.globl _native_ufs_store_mode
_native_ufs_store_mode:
 mov w0, #0
 ret
.globl _native_ufs_store_open
_native_ufs_store_open:
 mov w0, #0
 ret
.globl _native_ufs_store_read
_native_ufs_store_read:
 movn w0, #0
 ret
.globl _native_ufs_store_readv
_native_ufs_store_readv:
 movn w0, #0
 ret
.globl _native_ufs_store_write
_native_ufs_store_write:
 movn w0, #0
 ret
.globl _native_ufs_store_write_cached
_native_ufs_store_write_cached:
 movn w0, #0
 ret
.globl _native_ufs_store_sync
_native_ufs_store_sync:
 movn w0, #0
 ret
// NativeVirtioBlock weak hook: -1 means this device is not a UFS window.
.globl _native_ufs_block_authenticates
_native_ufs_block_authenticates:
 movn w0, #0
 ret
.globl _native_ufs_store_gpt_check
_native_ufs_store_gpt_check:
 mov w0, #0
 ret
