ENTRY(_start)

SECTIONS
{
    . = 0x40080000;
    __text_start = .;

    .text : {
        KEEP(*(.text.boot))
        . = ALIGN(2048);
        KEEP(*(.text.vectors))
        . = ALIGN(2048);
        KEEP(*(.text.vectors.el2))
        *(.text .text.*)
    }

    . = ALIGN(4096);
    __text_end = .;

    .rodata : {
        *(.rodata .rodata.*)
    }

    . = ALIGN(4096);
    __rodata_end = .;

    .data : {
        *(.data .data.*)
    }

    .bss (NOLOAD) : {
        . = ALIGN(16);
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(16);
    . += 65536;
    __stack_top = .;

    . = ALIGN(4096);
    __heap_frames_start = .;
    . += 65536;
    __heap_frames_end = .;

    . = ALIGN(4096);
    __ram_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame)
        *(.eh_frame_hdr)
    }
}
