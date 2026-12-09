// SPDX-License-Identifier: GPL-3.0
// Copyright (C) 2026 SUSE S.A.
.section .text
.global _start

/*
 * Input defines: SPL_BYTES, FLASH_BYTES_LSL16, FLASH_DEST_LSL16
 *
 * Relocate flash.img content to FLASH_DEST_LSL16, based on the current PC, and
 * known layout of the stub-prefixed image:
 * [stub (SPL_BYTES + 64), u-boot-spl.bin (SPL_BYTES), flash.img (FLASH_BYTES_LSL16 << 16)]
 * After that, relocate the position-dependent u-boot-spl.bin over the stub.
 *
 * SPL_BYTES must be a multiple of 4K.
 */
_start:
/* use non-global label for addr */
stub_start:
	/* determine the PC-relative source addr for flash.img */
	adr	x0, spl_start
	add	x0, x0, #SPL_BYTES
	movz	x1, #FLASH_DEST_LSL16, lsl #16
	movz	x2, #FLASH_BYTES_LSL16, lsl #16

copy_loop:
	/* copy 16-byte (register pair) chunks */
	ldp	x3, x4, [x0], #16
	stp	x3, x4, [x1], #16
	subs	x2, x2, #16
	b.ne	copy_loop

	/* init source, dest and length for SPL copy */
	adr	x0, spl_start
	adr	x1, stub_start
	mov	x2, #SPL_BYTES
	b spl_copy_loop

/* pad out to full SPL bytes so that copy won't affect PC addr */
.balign SPL_BYTES
/* memory up to here is clobbered by the following copy loop */
spl_copy_loop:
	ldp	x3, x4, [x0], #16
	stp	x3, x4, [x1], #16
	subs	x2, x2, #16
	b.ne	spl_copy_loop

	/* memory barrier */
	dsb	sy
	/* invalidate instruction cache following overwrite */
	ic	iallu
	dsb	sy
	isb
	/* jump to u-boot-spl.bin copy */
	b	stub_start

/* pad to 64-bytes */
.balign 64
spl_start:
