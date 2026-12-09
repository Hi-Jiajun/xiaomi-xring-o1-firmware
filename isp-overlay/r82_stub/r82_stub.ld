/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * [ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]
 *
 * r82_stub.ld - Strict W^X page-separated linker script placing the minimal
 * Cortex-R82 research stub at XRISP_RPROC_BOOT_ADDR (0x80000000) inside
 * rproc-boot-da (0x80000000 .. 0x85BFFFFF, 92 MiB).
 */

ENTRY(_start)

MEMORY
{
    /* Conservative 1 MiB slice inside rproc-boot-da [0x80000000, 0x85C00000). */
    R82_BOOT (rwx) : ORIGIN = 0x80000000, LENGTH = 0x00100000
}

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x80000000;

    .text : ALIGN(0x1000)
    {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } > R82_BOOT :text

    . = ALIGN(0x1000);
    .rodata : ALIGN(0x1000)
    {
        KEEP(*(.rodata.banner))
        *(.rodata .rodata.*)
    } > R82_BOOT :rodata

    .resource_table : ALIGN(8)
    {
        KEEP(*(.resource_table))
    } > R82_BOOT :rodata

    . = ALIGN(0x1000);
    .data : ALIGN(0x1000)
    {
        *(.data .data.*)
    } > R82_BOOT :data

    .bss (NOLOAD) : ALIGN(0x1000)
    {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __stack_bottom = .;
        . += 0x4000; /* 16 KiB primary-core stack */
        . = ALIGN(16);
        __stack_top = .;
        __bss_end = .;
    } > R82_BOOT :data

    /DISCARD/ :
    {
        *(.comment)
        *(.note.gnu.build-id)
        *(.note.GNU-stack)
        *(.eh_frame*)
        *(.ARM.*)
    }
}
