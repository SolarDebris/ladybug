/*
 * t_smp: the ESP32's two cores (PLAN.md M23, E2-3/E2-4), on the fork's
 * -M esp32 -kernel and ladybug. The PRO_CPU writes a stub into RTC slow
 * memory, selects the APP_CPU's other reset vector there (RTC_CNTL's static
 * vector select), and starts it through DPORT: a reset pulse, its clock
 * gate on, RunStall off. The two then take turns: the APP_CPU
 * counts in shared DRAM and interrupts the PRO_CPU through the cross-core
 * interrupt (FROM_CPU_0, mapped by the interrupt matrix to the PRO_CPU's
 * line 2), the PRO_CPU spins on the count; the PRO_CPU moves the clock to
 * the PLL (RTC_CNTL CLK_CONF; DPORT's CPU_PER_CONF write after it does
 * nothing in the fork until the next CLK_CONF write), then wakes the
 * APP_CPU from WAITI with the other cross-core interrupt (FROM_CPU_1, to the
 * APP_CPU's line 3), and each core sleeps in WAITI to its own CCOMPARE0. The interleaving of the
 * two cores' instructions -- the trace -- is the scheduler's. Prints DONE.
 */
	.section .text, "ax"
	.literal_position
	.literal .Lvec, vectors
	.literal .Lslow, 0x50000000
	.literal .Lstub, stub
	.literal .Lrtc, 0x3ff48000
	.literal .Ldport, 0x3ff00000
	.literal .Lshared, shared
	.literal .Lsel, 0x2000
	.literal .Lpll, 0x08000000
	.literal .Luart, 0x3ff40000
	.align 4
	.global _start
_start:
	movi	a0, 0
	movi	a15, 0
	l32r	a2, .Lvec
	wsr.vecbase a2
	/* The stub into RTC slow memory. */
	l32r	a3, .Lslow
	l32r	a4, .Lstub
	l32i	a5, a4, 0
	s32i	a5, a3, 0
	l32i	a5, a4, 4
	s32i	a5, a3, 4
	l32i	a5, a4, 8
	s32i	a5, a3, 8
	l32i	a5, a4, 12
	s32i	a5, a3, 12
	memw
	/* The APP_CPU's reset vector: 0x50000000 (select 0), the PRO_CPU's 1. */
	l32r	a10, .Lrtc
	l32r	a5, .Lsel
	s32i	a5, a10, 0x34
	/* The matrix: FROM_CPU_0 (source 24) to the PRO_CPU's line 2. */
	l32r	a11, .Ldport
	movi	a5, 2
	s32i	a5, a11, 0x164
	/* Start the APP_CPU: a reset pulse (to the selected vector), then its
	   clock gate on and RunStall off. */
	movi	a5, 1
	s32i	a5, a11, 0x2c
	s32i	a0, a11, 0x2c
	memw
	s32i	a5, a11, 0x30
	s32i	a0, a11, 0x34
	memw
	/* Line 2 on, interrupts open. */
	movi	a5, 4
	wsr.intenable a5
	wsr.ps	a0
	rsync
	/* Spin on the APP_CPU's count. */
	l32r	a6, .Lshared
	movi	a8, 0
1:	l32i	a7, a6, 0
	addi	a8, a8, 1
	blti	a7, 3, 1b
	/* CCOUNT read by read (the time's phase), then the clock: the PLL
	   (80 MHz), then 160 MHz. */
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	rsr.ccount a9
	l32r	a5, .Lpll
	s32i	a5, a10, 0x70
	rsr.ccount a9
	movi	a5, 1
	s32i	a5, a11, 0x3c
	rsr.ccount a9
	rsr.ccount a9
	/* Wake the APP_CPU: FROM_CPU_1. */
	movi	a5, 1
	s32i	a5, a11, 0xe0
	memw
	/* Sleep to CCOMPARE0. */
	rsr.ccount a9
	addi	a9, a9, 60
	wsr.ccompare0 a9
	movi	a5, 0x44
	wsr.intenable a5
	waiti	0
	rsr.ccount a9
	/* Wait for the APP_CPU to finish. */
	movi	a12, 100
2:	l32i	a7, a6, 0
	addi	a8, a8, 1
	bne	a7, a12, 2b
	rsr.ccount a9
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

/* The APP_CPU, from the stub. */
	.align 4
app_entry:
	movi	a0, 0
	movi	a15, 0
	l32r	a2, .Lvec
	wsr.vecbase a2
	l32r	a6, .Lshared
	l32r	a3, .Ldport
	rsr.prid a10
3:	movi	a11, 50
4:	addi	a11, a11, -1
	bnez	a11, 4b
	l32i	a7, a6, 0
	addi	a7, a7, 1
	s32i	a7, a6, 0
	memw
	movi	a5, 1
	s32i	a5, a3, 0xdc
	memw
	blti	a7, 6, 3b
	/* FROM_CPU_1 (source 25) to its line 3; WAITI for the PRO_CPU's
	   interrupt after its clock change, then sleep to its own CCOMPARE0. */
	movi	a5, 3
	s32i	a5, a3, 0x27c
	memw
	wsr.ps	a0
	rsync
	movi	a5, 0x08
	wsr.intenable a5
	waiti	0
	movi	a5, 0x40
	wsr.intenable a5
	rsr.ccount a9
	addi	a9, a9, 100
	wsr.ccompare0 a9
	waiti	0
	rsr.ccount a9
	movi	a7, 100
	s32i	a7, a6, 0
	memw
5:	j	5b

/*
 * The vectors (both cores'): a level-1 interrupt at +0x300 -- line 2, the
 * PRO_CPU's cross-core one (cleared at DPORT), line 6, CCOMPARE0 (written
 * far off),
 * or line 3, the APP_CPU's cross-core one -- counted in a15.
 */
	.section .vectors, "ax"
	.align 1024
vectors:
	.org vectors + 0x300
kernel:
	rsr.interrupt a13
	bbci	a13, 2, 6f
	movi	a14, 0x3ff
	slli	a14, a14, 20
	movi	a12, 0
	s32i	a12, a14, 0xdc
	memw
	addi	a15, a15, 1
6:	bbci	a13, 3, 8f
	movi	a14, 0x3ff
	slli	a14, a14, 20
	movi	a12, 0
	s32i	a12, a14, 0xe0
	memw
	addi	a15, a15, 0x10
8:	bbci	a13, 6, 7f
	rsr.ccount a14
	addi	a14, a14, -1
	wsr.ccompare0 a14
	addmi	a15, a15, 0x100
7:	rfe
	.org vectors + 0x3c0
double:
	j	double

	.section .data
	.align 4
stub:
	/* j 1f; the entry; 1: l32r a0, the entry; jx a0 (the fork's -kernel stub). */
	.byte 0x06, 0x01, 0x00, 0x00
	.word app_entry
	.byte 0x01, 0xff, 0xff, 0xa0, 0x00, 0x00, 0x00, 0x00
shared:
	.word 0
