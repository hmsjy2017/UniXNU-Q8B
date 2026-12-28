// QEMU virt only. Check the DarwinBoot ABI after ExitBootServices.
// This payload never goes on the board or touches Q8B device registers.
.text
.global _start
_start:
    adr x10, fail
    mrs x1, CurrentEL
    cmp x1, #4
    b.ne print
    ldr w1, [x0]
    mov w2, #2
    movk w2, #2, lsl #16
    cmp w1, w2
    b.ne print
    ldr x1, [x0, #24]
    mov x2, #0x40000000
    cmp x1, x2
    b.ne print
    ldr x2, [x0, #8]
    ldr x3, [x0, #16]
    ldr x4, [x0, #0x60]
    sub x4, x4, x2
    cmp x4, x1
    b.hs print
    add x4, x4, x3
    ldr w5, [x0, #0x68]
    cmp w5, #4096
    b.lo print
    // First property of the root node is name = "device-tree".
    ldr w6, [x4, #44]
    adr x7, prefix
    ldr w7, [x7]
    cmp x6, x7
    b.ne print
    // MMU off: read 4-byte aligned ADT values as pairs of words.
    mov x8, #DRAM_BASE_OFFSET
    add x8, x4, x8
    ldp w6, w7, [x8]
    orr x6, x6, x7, lsl #32
    cmp x6, x3
    b.ne print
    mov x8, #DRAM_SIZE_OFFSET
    add x8, x4, x8
    ldp w6, w7, [x8]
    orr x6, x6, x7, lsl #32
    cmp x6, x1
    b.ne print
    adr x10, pass
print:
    mov x1, #0x09000000
1:  ldrb w2, [x10], #1
    cbz w2, 3f
2:  ldr w3, [x1, #24]
    tbnz w3, #5, 2b
    str w2, [x1]
    b 1b
3:  wfe
    b 3b
.balign 8
prefix: .ascii "device-t"
pass: .asciz "VIRT PASS EL1 boot_args and ADT DRAM window (test payload, no XNU)\r\n"
fail: .asciz "VIRT FAIL boot_args\r\n"
