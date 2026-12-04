#
#
.section .text
.global _start

/*
 * Input defines: SPL_BYTES, FLASH_BYTES_LSL16, FLASH_DEST_LSL16
 *
 * Relocate flash.img content to FLASH_DEST_LSL16, based on the current PC, and
 * known layout of the stub-prefixed image:
 * [stub (64), u-boot-spl.bin (SPL_BYTES), flash.img (FLASH_BYTES_LSL16 << 16)]
 *
 * SPL_BYTES must be a multiple of 4K.
 */
_start:
	/* determine the PC-relative source addr */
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

	/* memory barrier */
	dsb	sy
	/* jump to u-boot-spl.bin */
	b	spl_start

/* pad to 64-bytes */
.balign 64
spl_start:
