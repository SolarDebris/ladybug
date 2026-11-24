/*
 * t_core: what the ESP32's core configuration adds or changes (PLAN.md M23,
 * E2-2), on the fork's -M esp32 -kernel and ladybug: unaligned loads and
 * stores done by the hardware (no alignment exception), L32AI, S32RI and
 * S32C1I with their address rounded down; MEMCTL's writable bits; PRID;
 * the coprocessor-disabled exception (CPENABLE clear, an FPU op, RUR FCR)
 * and the illegal-instruction one of RECIP0.S and RSQRT0.S (in the ISA, not
 * translated), through a vector table of the test's own; MUL32_HIGH's
 * MULUH and MULSH; S32C1I's ATOMCTL check (the reset value's bypass field
 * errs). Prints DONE.
 */
	.section .text, "ax"
	.literal_position
	.literal .Ldata, data
	.literal .Luart, 0x3ff40000
	.literal .Lvec, vectors
	.literal .Lbig, 0x89abcdef
	.align 4
	.global _start
_start:
	movi	a0, 0
	l32r	a2, .Ldata
	/* Unaligned accesses, each size. */
	l32i	a3, a2, 0
	addi	a4, a2, 1
	l32i	a5, a4, 0
	addi	a4, a2, 2
	l32i	a5, a4, 0
	addi	a4, a2, 3
	l32i	a5, a4, 4
	l16ui	a5, a4, 0
	l16si	a5, a4, 2
	addi	a4, a2, 5
	l32r	a6, .Lbig
	s32i	a6, a4, 0
	s16i	a6, a4, 6
	l32i	a5, a2, 4
	l32i	a5, a2, 8
	/* The MO_ALIGN ops: the address rounded down. */
	l32ai	a5, a4, 0
	s32ri	a6, a4, 8
	l32i	a5, a2, 12
	l32i	a5, a2, 16
	/* S32C1I to bypass memory errs with ATOMCTL's reset value (0x28:
	   the bypass field 0); first that, then with 0x15. */
	l32r	a5, .Lvec
	wsr.vecbase a5
	movi	a5, 0x0f
	wsr.ps	a5
	rsync
	movi	a9, 0
	movi	a7, 0x55
	addi	a4, a2, 13
	s32c1i	a7, a4, 0
	movi	a5, 0x15
	wsr.atomctl a5
	wsr.scompare1 a6
	movi	a7, 0x55
	addi	a4, a2, 13
	s32c1i	a7, a4, 0
	l32i	a5, a2, 12
	/* MEMCTL, PRID, CPENABLE. */
	rsr.memctl a5
	movi	a7, -1
	wsr.memctl a7
	rsr.memctl a5
	wsr.memctl a0
	rsr.memctl a5
	rsr.prid a5
	rsr.cpenable a5
	rsr.vecbase a5
	rsr.atomctl a5
	/* MULUH, MULSH. */
	muluh	a5, a6, a6
	mulsh	a5, a6, a6
	movi	a7, -3
	mulsh	a5, a6, a7
	muluh	a5, a6, a7
	/* The coprocessor-disabled exception. */
	movi	a8, 0
	wsr.cpenable a8
	rsync
	movi	a9, 0
	add.s	f0, f1, f2
	rur.fcr	a10
	wfr	f3, a10
	movi	a8, 1
	wsr.cpenable a8
	rsync
	add.s	f0, f1, f2
	rur.fcr	a10
	recip0.s f0, f1
	rsqrt0.s f0, f1
	rsr.exccause a5
	/* DONE on UART0. */
	l32r	a2, .Luart
	movi	a3, 'D'
	s8i	a3, a2, 0
	movi	a3, 'O'
	s8i	a3, a2, 0
	movi	a3, 'N'
	s8i	a3, a2, 0
	movi	a3, 'E'
	s8i	a3, a2, 0
	movi	a3, '\n'
	s8i	a3, a2, 0
	memw
done:
	j	done

	/*
	 * The vectors: kernel exceptions at +0x300 count in a9, note EXCCAUSE
	 * and EPC1 and return past the faulting instruction (3 bytes).
	 */
	.section .vectors, "ax"
	.align 1024
vectors:
	.org vectors + 0x300
kernel:
	addi	a9, a9, 1
	rsr.exccause a11
	rsr.epc1 a12
	addi	a12, a12, 3
	wsr.epc1 a12
	rfe
	.org vectors + 0x3c0
double:
	j	double

	.section .data
	.align 4
data:
	.word 0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x13121110, 0x17161514
	.space 32
