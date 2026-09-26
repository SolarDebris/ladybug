/*
 * A 64-bit guest for ladybug: print to the serial console, then exit.
 *
 *   make -C examples
 *   ladybug run --mode long examples/hello64.bin
 *
 * Built as a flat binary linked at 1 MiB, which is where ladybug loads one in
 * long and protected mode. ladybug has already put the CPU in 64-bit mode with
 * an identity-mapped address space, so there is no boot code to write here.
 */

	.code64
	.section .text
	.globl _start

/* Ports ladybug provides. */
	.set COM1,        0x3f8   /* 16550A data register */
	.set DEBUGCON,    0x0e9   /* one byte in, one byte out */
	.set DEBUG_EXIT,  0x0f4   /* writing here stops the machine */
	.set LADYBUG,     0x0f0   /* control port: 1 trace on, 2 off, 3 regs */

_start:
	lea	msg(%rip), %rsi
	call	puts

	/* Ask ladybug to print the register file, to show the control port. */
	mov	$LADYBUG, %dx
	mov	$3, %al
	out	%al, %dx

	/* Exit with status 0. */
	mov	$DEBUG_EXIT, %dx
	xor	%al, %al
	out	%al, %dx

	/* Not reached; if the exit port were missing we would stop here. */
	hlt

/* puts: write the NUL-terminated string at %rsi to COM1. */
puts:
	mov	$COM1, %dx
1:	lodsb
	test	%al, %al
	je	2f
	out	%al, %dx
	jmp	1b
2:	ret

	.section .rodata
msg:
	.asciz	"hello from a ladybug guest\n"
