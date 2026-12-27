ENTRY(payload_entry)

SECTIONS
{
    . = 0;
    .text.entry : { *(.text.entry) }
    .text       : { *(.text*) }
    .rodata     : { *(.rodata*) }
    . = ALIGN(8);
    __payload_end = .;
    .bss (NOLOAD) : { *(.bss*) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.llvm_addrsig*) *(.dynamic*) *(.interp*) }
}
