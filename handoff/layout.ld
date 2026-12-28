ENTRY(_start)
SECTIONS {
  . = 0x1000;
  .text : { KEEP(*(.text.entry)) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) *(.got*) }
  .bss : { *(.bss*) *(COMMON) }
  ASSERT(_start == 0x1000, "wrong entry")
  ASSERT(. <= 0x8000, "overlap with tables")
  /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
