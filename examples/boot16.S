/*
 * A 16-bit guest for ladybug, laid out like a boot sector.
 *
 *   make -C examples
 *   ladybug run --mode real examples/boot16.bin
 *
 * Loaded at 0x7c00, the address a BIOS loads an MBR to, so this is the shape a
 * real boot sector has. Note that ladybug is not a BIOS: there are no INT 10h
 * services, so output goes to the serial port directly.
 */

	.code16
	.section .text
	.globl _start

	.set COM1,       0x3f8
	.set DEBUG_EXIT, 0x0f4

_start:
	cli
	xor	%ax, %ax
	mov	%ax, %ds
	mov	%ax, %es
	mov	%ax, %ss
	mov	$0x7c00, %sp

	mov	$msg, %si
	call	puts

	mov	$DEBUG_EXIT, %dx
	xor	%al, %al
	out	%al, %dx
	hlt

puts:
	mov	$COM1, %dx
1:	lodsb
	test	%al, %al
	je	2f
	out	%al, %dx
	jmp	1b
2:	ret

msg:
	.asciz	"hello from real mode\r\n"

	/* Pad to a 512-byte sector and stamp the boot signature, so that this
	   is also a valid MBR for other tools to look at. */
	.org	510
	.byte	0x55, 0xaa
