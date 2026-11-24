/*
 * t_fpu: the ESP32 core's FPU and booleans (PLAN.md M23, E2-2), on the
 * fork's -M esp32 -kernel and on ladybug's machines/esp32.json with the ELF
 * as image. Every result lands in an address register, so the trace (the
 * oracle's and ladybug's) carries it: the arithmetic, MADD/MSUB, MKDADJ and
 * MKSADJ, the compares into BR, the conversions with their scales, the
 * flags through RUR FSR, each in the four rounding modes, over every pair
 * of a table of awkward values (zeros, infinities, quiet and signalling
 * NaNs, denormals, the largest float, values past 32 bits); then the
 * boolean ops, the post-increment loads and stores, S32NB. Prints DONE on
 * UART0 at the end.
 */
	.section .text, "ax"
	.literal_position
	.literal .Lvals, vals
	.literal .Lvals_end, vals_end
	.literal .Lscratch, scratch
	.literal .Luart, 0x3ff40000
	.literal .Lbr, 0x5a3c
	.literal .Lfsr, 0xf80
	.align 4
	.global _start
_start:
	movi	a0, 0
	movi	a15, 0
mode_loop:
	wur.fcr	a15
	l32r	a2, .Lvals
	l32r	a4, .Lvals_end
outer:
	l32r	a3, .Lvals
inner:
	wur.fsr	a0
	lsi	f0, a2, 0
	lsi	f1, a3, 0
	add.s	f2, f0, f1
	rfr	a5, f2
	sub.s	f2, f0, f1
	rfr	a5, f2
	mul.s	f2, f0, f1
	rfr	a5, f2
	mov.s	f2, f0
	madd.s	f2, f0, f1
	rfr	a5, f2
	mov.s	f2, f1
	msub.s	f2, f0, f1
	rfr	a5, f2
	mov.s	f2, f1
	mkdadj.s f2, f0
	rfr	a5, f2
	mksadj.s f2, f0
	rfr	a5, f2
	rur.fsr	a6
	un.s	b0, f0, f1
	oeq.s	b1, f0, f1
	ueq.s	b2, f0, f1
	olt.s	b3, f0, f1
	ult.s	b4, f0, f1
	ole.s	b5, f0, f1
	ule.s	b6, f0, f1
	rsr.br	a7
	rur.fsr	a6
	wur.fsr	a0
	round.s	a8, f0, 0
	trunc.s	a8, f0, 1
	floor.s	a8, f0, 2
	ceil.s	a8, f0, 0
	round.s	a8, f0, 15
	utrunc.s a8, f0, 0
	utrunc.s a8, f0, 4
	rur.fsr	a6
	wur.fsr	a0
	rfr	a9, f1
	float.s	f3, a9, 0
	rfr	a10, f3
	float.s	f3, a9, 7
	rfr	a10, f3
	ufloat.s f3, a9, 0
	rfr	a10, f3
	ufloat.s f3, a9, 15
	rfr	a10, f3
	rur.fsr	a6
	abs.s	f3, f0
	rfr	a10, f3
	neg.s	f3, f0
	rfr	a10, f3
	mov.s	f3, f1
	moveqz.s f3, f0, a9
	rfr	a10, f3
	movnez.s f3, f0, a9
	rfr	a10, f3
	movltz.s f3, f1, a9
	rfr	a10, f3
	movgez.s f3, f0, a9
	rfr	a10, f3
	movf.s	f3, f1, b3
	rfr	a10, f3
	movt.s	f3, f0, b3
	rfr	a10, f3
	addexpm.s f3, f1
	rfr	a10, f3
	div0.s	f3, f0
	nexp01.s f3, f0
	maddn.s	f3, f0, f1
	divn.s	f3, f0, f1
	rfr	a10, f3
	addi	a3, a3, 4
	bne	a3, a4, inner
	addi	a2, a2, 4
	bne	a2, a4, outer
	addi	a15, a15, 1
	bnei	a15, 4, mode_loop

	/* FSR and FCR as written. */
	l32r	a5, .Lfsr
	wur.fsr	a5
	rur.fsr	a6
	wur.fsr	a0
	movi	a5, 0x7f
	wur.fcr	a5
	rur.fcr	a6
	wur.fcr	a0
	rur.fcr	a6

	/* The booleans. */
	l32r	a5, .Lbr
	wsr.br	a5
	andb	b0, b1, b2
	andbc	b3, b4, b5
	orb	b6, b7, b8
	orbc	b9, b10, b11
	xorb	b12, b13, b14
	rsr.br	a6
	any4	b15, b4
	all4	b0, b8
	any8	b1, b0
	all8	b2, b8
	rsr.br	a6
	movi	a7, 0
	bf	b3, 1f
	movi	a7, 1
1:	bt	b3, 2f
	movi	a7, 2
2:	bf	b6, 3f
	movi	a7, 3
3:	movf	a8, a5, b4
	movt	a9, a5, b4
	movf	a8, a6, b6
	movt	a9, a6, b6
	movi	a5, -1
	wsr.br	a5
	rsr.br	a6
	all8	b0, b8
	any4	b1, b12
	rsr.br	a6
	wsr.br	a0
	rsr.br	a6

	/* Post-increment loads and stores, CONST.S, S32NB. */
	l32r	a2, .Lvals
	lsip	f4, a2, 4
	lsip	f5, a2, 8
	movi	a3, 12
	lsxp	f6, a2, a3
	lsx	f7, a2, a3
	rfr	a10, f4
	rfr	a10, f5
	rfr	a10, f6
	rfr	a10, f7
	l32r	a2, .Lscratch
	ssip	f4, a2, 4
	ssxp	f5, a2, a3
	ssx	f6, a2, a3
	ssi	f7, a2, 4
	movi	a5, 0x123
	s32nb	a5, a2, 8
	l32r	a2, .Lscratch
	l32i	a10, a2, 0
	l32i	a10, a2, 4
	l32i	a10, a2, 16
	l32i	a10, a2, 20
	l32i	a10, a2, 28
	l32i	a10, a2, 32
	const.s	f8, 0
	rfr	a10, f8
	const.s	f8, 1
	rfr	a10, f8
	const.s	f8, 2
	rfr	a10, f8
	const.s	f8, 3
	rfr	a10, f8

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

	.section .data
	.align 4
vals:
	.word 0x3f800000, 0x40000000, 0xbfc00000, 0x00000000, 0x80000000, 0x7f800000
	.word 0xff800000, 0x7fc00001, 0x7f800001, 0xffa00002, 0x7f7fffff, 0x00000001
	.word 0x4f32d05e, 0xcf32d05e, 0x40200000, 0x3effffff, 0x00800000, 0xc0200000
vals_end:
	.word 0, 0, 0, 0
scratch:
	.space 64
