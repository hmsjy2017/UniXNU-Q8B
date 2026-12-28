// SPDX-License-Identifier: BSD-2-Clause-Patent
// x0 points at DarwinBoot boot_args in the physical window. No firmware calls.
.section .text.entry, "ax"
.global _start
_start:
    msr daifset, #15
    adr x1, _start
    sub x1, x1, #1, lsl #12
    add x2, x1, #0x20, lsl #12
    mov sp, x2
    adr x3, vectors
    msr vbar_el1, x3
    isb
    mov x28, x0
    bl check
stop:
    wfi
    b stop

// The image is identity mapped during the trial. Return to physical addressing
// before drawing a fault code. Don't rely on any interrupted C stack frames.
fault:
    mrs x1, esr_el1
    mrs x2, elr_el1
    mrs x3, sctlr_el1
    bic x3, x3, #1
    msr sctlr_el1, x3
    isb
    adr x4, _start
    sub x4, x4, #1, lsl #12
    sub x2, x2, x4
    add x4, x4, #0x20, lsl #12
    mov sp, x4
    mov x0, x28
    bl show_fault
    b stop

// Use the current EL1 instruction address key, never export or replace keys.
.global pac_check
pac_check:
    mrs x9, sctlr_el1
    orr x10, x9, #(1 << 31)
    msr sctlr_el1, x10
    isb
    mov x10, x0
    mov x11, #1
    mov x12, #0
1:  pacia x10, x11
    cmp x10, x0
    cinc x12, x12, ne
    autia x10, x11
    cmp x10, x0
    b.ne 2f
    add x11, x11, #1
    cmp x11, #5
    b.ne 1b
    cmp x12, #0
    cset x0, ne
    b 3f
2:  mov x0, #0
3:  msr sctlr_el1, x9
    isb
    ret

// x0=L2 PA, x1=virtual alias for a single 16 KiB page. Caches stay off.
// 36-bit VA, 40-bit PA, EPD1=1, TG0=16K, inner-shareable, uncached tables.
.global page_check
page_check:
    mrs x9, sctlr_el1
    mrs x10, tcr_el1
    mrs x11, mair_el1
    mrs x12, ttbr0_el1
    mov x13, #0x44
    mov x14, #0xb01c
    movk x14, #0x809c, lsl #16
    movk x14, #2, lsl #32
    dsb sy
    msr mair_el1, x13
    msr tcr_el1, x14
    isb
    msr ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb sy
    isb
    orr x13, x9, #1
    msr sctlr_el1, x13
    isb
    ldr x0, [x1]
    dsb sy
    msr sctlr_el1, x9
    isb
    msr ttbr0_el1, x12
    msr tcr_el1, x10
    msr mair_el1, x11
    isb
    tlbi vmalle1
    dsb sy
    isb
    ret

#ifdef Q8B_IRQ
// IRQ is unmasked only inside this leaf function. Reserve x14 and x15
// throughout the wait. Return with IRQs masked, leaving IAR to the caller.
.global wait_irq
wait_irq:
    mov x14, xzr
    mrs x9, cntvct_el0
    movz x10, #0x100, lsl #16
    msr daifclr, #2
    isb
1:  cbnz x14, 2f
    mrs x11, cntvct_el0
    sub x11, x11, x9
    cmp x11, x0
    b.hs 2f
    subs x10, x10, #1
    b.ne 1b
2:  msr daifset, #2
    isb
    mov x0, x14
    ret
irq_vector:
    mrs x15, spsr_el1
    orr x15, x15, #0x80
    msr spsr_el1, x15
    mov x14, #1
    eret
#endif

.balign 2048
vectors:
.set slot, 0
.rept 16
#ifdef Q8B_IRQ
    .if (slot == 1) || (slot == 5)
    b irq_vector
    .else
    b fault
    .endif
#else
    b fault
#endif
    .set slot, slot+1
    .balign 128
.endr
