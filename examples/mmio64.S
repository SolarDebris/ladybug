/*
 * Demonstrates ladybug's MMIO tracing: touch an address that is not RAM and
 * watch every access get logged.
 *
 *   make -C examples
 *   ladybug run examples/mmio64.bin --mmio 0xfebf0000:0x1000:ram:nic --mmio-trace
 *
 * Reads from an undeclared MMIO address come back as zero; declare a region
 * with --mmio to decide what the guest sees instead.
 */

	.code64
	.section .text
	.globl _start

	.set DEVICE,     0xfebf0000
	.set DEBUG_EXIT, 0x0f4

_start:
	mov	$DEVICE, %rbx

	/* Write a magic value into the device's first register... */
	movl	$0xdeadbeef, (%rbx)
	/* ...and read it back. With `:ram` it comes back; with the default
	   `:zero` policy it reads as zero. */
	movl	(%rbx), %eax

	/* A byte-wide access at an unaligned offset, to show the length and
	   address in the trace. */
	movb	$0x41, 7(%rbx)
	movzbl	9(%rbx), %ecx

	mov	$DEBUG_EXIT, %dx
	xor	%al, %al
	out	%al, %dx
	hlt
