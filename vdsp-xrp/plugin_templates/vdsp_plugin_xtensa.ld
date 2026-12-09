/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * vdsp_plugin_xtensa.ld - ELF32 linker script for XRING O1 VDSP
 * (Cadence Vision Q8 scalar subset) loadable PIL plugins.
 *
 * Real-silicon XRING O1 stock sram.bin validate_dynamic_splitload (0x10195508)
 * mandates:
 *   PH[0] PT_LOAD (PF_R | PF_X       = 5, p_align = 0x80): 0x01000000 (.init/.text/.fini)
 *   PH[1] PT_LOAD (PF_R | PF_W | PF_X= 7, p_align = 0x80): 0x02000000 (.rodata/.data/.bss)
 *   PH[2] PT_LOAD (PF_W | PF_X       = 3, p_align = 0x80): 0x03000000 (.dynamic/.dynstr/.rela.got)
 *   PH[3] PT_DYNAMIC (PF_R | PF_W    = 6, p_align = 0x04): 0x03000000 (.dynamic)
 * (PH[2]/PH[3] are synthesized deterministically by build_plugin_templates.py.)
 *
 * All ALLOC section headers keep code and data strictly separated (zero W+X
 * sections), zero executable stack, zero overlap with VDSP SRAM (0x10000000),
 * SROM (0x50000000), or HPC MMIO (0xE9000000).
 */
OUTPUT_FORMAT("elf32-xtensa-le")
OUTPUT_ARCH(xtensa)
ENTRY(pil_start)

PHDRS
{
  text PT_LOAD FLAGS(5); /* PF_R | PF_X */
  data PT_LOAD FLAGS(7); /* PF_R | PF_W | PF_X (required by sram.bin 0x1019556d) */
}

SECTIONS
{
  . = 0x01000000;
  .text : ALIGN(128)
  {
    KEEP(*(.init))
    . = ALIGN(4);
    KEEP(*(.text.pil_start))
    . = ALIGN(4);
    *(.text .text.*)
    . = ALIGN(4);
    KEEP(*(.fini))
  } :text

  . = 0x02000000;
  .rodata : ALIGN(128)
  {
    KEEP(*(.rodata.vdsp_desc))
    *(.rodata .rodata.*)
  } :data

  .data : ALIGN(128)
  {
    *(.data .data.*)
  } :data

  .bss (NOLOAD) : ALIGN(128)
  {
    *(.bss .bss.*)
    *(COMMON)
  } :data

  /DISCARD/ :
  {
    *(.comment)
    *(.note*)
    *(.xtensa.info)
    *(.xt.prop)
    *(.xt.lit)
    *(.eh_frame*)
    *(.debug*)
  }
}
