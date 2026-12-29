// QEMU-only weak fallbacks: NativeRamBlock persistence hooks are absent without ShengUfs.
.text
.globl _native_ufs_store_mode
.weak _native_ufs_store_mode
_native_ufs_store_mode:
 mov w0, #0
 ret
.globl _native_ufs_store_open
.weak _native_ufs_store_open
_native_ufs_store_open:
 mov w0, #0
 ret
.globl _native_ufs_store_read
.weak _native_ufs_store_read
_native_ufs_store_read:
 mov w0, #-1
 ret
.globl _native_ufs_store_readv
.weak _native_ufs_store_readv
_native_ufs_store_readv:
 mov w0, #-1
 ret
.globl _native_ufs_store_write
.weak _native_ufs_store_write
_native_ufs_store_write:
 mov w0, #-1
 ret
.globl _native_ufs_store_write_cached
.weak _native_ufs_store_write_cached
_native_ufs_store_write_cached:
 mov w0, #-1
 ret
.globl _native_ufs_store_sync
.weak _native_ufs_store_sync
_native_ufs_store_sync:
 mov w0, #-1
 ret
.globl _native_ufs_store_gpt_check
.weak _native_ufs_store_gpt_check
_native_ufs_store_gpt_check:
 mov w0, #0
 ret
