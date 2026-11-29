/*
 * t_clk: the ESP32 CPU clock at run time (PLAN.md M23, E2-3), on the fork's
 * -M esp32 -kernel and ladybug: CCOUNT read around each change of RTC_CNTL's
 * SoC clock select (the crystal, the PLL) and DPORT's CPU period select (80,
 * 160, 240 MHz), each change rebasing the count; CCOMPARE0 armed across a
 * change and waited for in WAITI. Prints DONE.
 */
	.section .text, "ax"
	.literal_position
	.literal .Lrtc, 0x3ff48000
	.literal .Ldport, 0x3ff00000
	.literal .Lpll, 0x08000000
	.literal .Lvec, vectors
	.literal .Luart, 0x3ff40000
	.align 4
	.global _start
_start:
	movi	a0, 0
	movi	a15, 0
	l32r	a10, .Lrtc
	l32r	a11, .Ldport
	l32r	a2, .Lvec
	wsr.vecbase a2
	movi	a6, 0
again:
	rsr.ccount a9
	rsr.ccount a9
	nop
	rsr.ccount a9
	/* The PLL: 80 MHz. */
	l32r	a5, .Lpll
	s32i	a5, a10, 0x70
	rsr.ccount a9
	rsr.ccount a9
	nop
	rsr.ccount a9
	/* 160 MHz, 240 MHz, 80 MHz. */
	movi	a5, 1
	s32i	a5, a11, 0x3c
	rsr.ccount a9
	rsr.ccount a9
	movi	a5, 2
	s32i	a5, a11, 0x3c
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	s32i	a0, a11, 0x3c
	rsr.ccount a9
	rsr.ccount a9
	/* A timer armed at 80 MHz, the clock to 240 MHz, and WAITI. */
	rsr.ccount a9
	addi	a9, a9, 100
	wsr.ccompare0 a9
	movi	a5, 2
	s32i	a5, a11, 0x3c
	rsr.ccount a9
	movi	a5, 0x40
	wsr.intenable a5
	wsr.ps	a0
	rsync
	waiti	0
	rsr.ccount a9
	movi	a5, 0x1f
	wsr.ps	a5
	rsync
	/* Back to the crystal. */
	s32i	a0, a10, 0x70
	rsr.ccount a9
	rsr.ccount a9
	s32i	a0, a11, 0x3c
	rsr.ccount a9
	addi	a6, a6, 1
	bnei	a6, 3, again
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

	.section .vectors, "ax"
	.align 1024
vectors:
	.org vectors + 0x300
kernel:
	rsr.ccount a14
	addi	a14, a14, -1
	wsr.ccompare0 a14
	addi	a15, a15, 1
	rfe
	.org vectors + 0x3c0
double:
	j	double
