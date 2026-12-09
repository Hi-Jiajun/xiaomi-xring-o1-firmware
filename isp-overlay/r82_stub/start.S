/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * [ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]
 *
 * start.S - Minimal independent AArch64 (Cortex-R82 / ARMv8-R64) reset vector
 * for isolated XRISP_NORMAL_BOOT ELFCLASS64 static audit & hardware-bringup
 * research. Performs zero MMIO reads/writes, zero SMC/HVC calls, parks core 1
 * immediately in low-power WFI, clears .bss on core 0, invokes the pure-RAM
 * resource-table self-check, and enters WFI.
 */

    .section .text.boot, "ax", %progbits
    .global _start
    .type _start, %function
    .balign 4

_start:
    /* Mask asynchronous exceptions (DAIF) during early reset park. */
    msr daifset, #0xf
    isb

    /* Identify core affinity (Aff0). Secondary Cortex-R82 core parks in WFI. */
    mrs x0, mpidr_el1
    and x0, x0, #0xff
    cbnz x0, .Lpark_wfi

    /* Configure 16-byte aligned static stack inside rproc-boot-da .bss. */
    adrp x1, __stack_top
    add  x1, x1, :lo12:__stack_top
    and  x1, x1, #0xfffffffffffffff0
    mov  sp, x1

    /* Clear .bss in 8-byte steps (__bss_start and __bss_end are 16B aligned). */
    adrp x1, __bss_start
    add  x1, x1, :lo12:__bss_start
    adrp x2, __bss_end
    add  x2, x2, :lo12:__bss_end
.Lbss_loop:
    cmp  x1, x2
    b.hs .Lbss_done
    str  xzr, [x1], #8
    b    .Lbss_loop

.Lbss_done:
    mov  x29, #0
    mov  x30, #0
    bl   xring_r82_stub_main

.Lpark_wfi:
    dsb  sy
    wfi
    b    .Lpark_wfi

    .size _start, . - _start
