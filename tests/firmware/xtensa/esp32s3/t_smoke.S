/*
 * t_smoke: the ESP32-S3's core and a few TIE instructions on the fork's
 * -M esp32s3 -kernel and ladybug (PLAN.md M23, ESP-3): SALT/SALTU, a Q
 * register loaded, moved and read back into address registers, an
 * accumulator written and read. Prints DONE.
 */
	.section .text, "ax"
	.literal_position
	.literal .Ldata, data
	.literal .Luart, 0x60000000
	.align 4
	.global _start
_start:
	movi	a0, 0
	l32r	a2, .Ldata
	movi	a3, -5
	movi	a4, 7
	salt	a5, a3, a4
	saltu	a6, a3, a4
	ee.vld.128.ip q1, a2, 16
	ee.movi.32.a q1, a7, 0
	ee.movi.32.a q1, a8, 1
	ee.movi.32.a q1, a9, 2
	ee.movi.32.a q1, a10, 3
	ee.vadds.s8 q2, q1, q1
	ee.movi.32.a q2, a7, 0
	ee.movi.32.a q2, a8, 3
	wur.accx_0 a4
	rur.accx_0 a11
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
	.align 16
data:
	.word 0x01020304, 0x7f80ff00, 0x11223344, 0xdeadbeef
	.word 0, 0, 0, 0
