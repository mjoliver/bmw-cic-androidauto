! AES-GCM decryption block kernel for SH-4 (little endian), see aa_gcm_fast.h.
!
! void aa_gcm_blocks_sh4(aa_gcm_job *j, const uint8_t *in, uint8_t *out, size_t nblocks)
!   r4 = j, r5 = in, r6 = out, r7 = nblocks (> 0 not required)
! For each 16-byte block, the same as aa_gcm_blocks_c:
!   y = y + 1 (big-endian counter in bytes 12..15); e = AES(y)
!   x = (x ^ c) * H (mbedTLS 8-bit table); out = c ^ e
! Job offsets: rk 0x00, nr 0x04, h 0x08, ft 0x0c, fsb 0x10, last8 0x14, y 0x18, x 0x28.
! ft: 256 entries of 16 bytes (T0..T3 of one index), so one base register
! reaches all four tables; r14 holds 0xff0 to scale a byte index by 16.
! Only r0..r7 are clobbered besides the saved r8..r14; no calls, no PC data.

	.text
	.little
	.align	2
	.global	aa_gcm_blocks_sh4
	.type	aa_gcm_blocks_sh4, @function

! idx16 of byte 0..3 of \w into r0
	.macro	IDX0 w
	extu.b	\w,r0
	shll2	r0
	shll2	r0
	.endm
	.macro	IDX1 w
	mov	\w,r0
	shlr2	r0
	shlr2	r0
	and	r14,r0
	.endm
	.macro	IDX2 w
	mov	\w,r0
	shlr8	r0
	shlr2	r0
	shlr2	r0
	and	r14,r0
	.endm
	.macro	IDX3 w
	mov	\w,r0
	shlr16	r0
	shlr8	r0
	shll2	r0
	shll2	r0
	.endm

! \d = rk ^ T0[b0 \a] ^ T1[b1 \b] ^ T2[b2 \c] ^ T3[b3 \e]   (r10 = rk, post-incremented)
	.macro	TCOL d,a,b,c,e
	mov.l	@r10+,\d
	IDX0	\a
	mov.l	@(r0,r11),r1
	xor	r1,\d
	IDX1	\b
	add	#4,r0
	mov.l	@(r0,r11),r1
	xor	r1,\d
	IDX2	\c
	add	#8,r0
	mov.l	@(r0,r11),r1
	xor	r1,\d
	IDX3	\e
	add	#12,r0
	mov.l	@(r0,r11),r1
	xor	r1,\d
	.endm
	.macro	ROUND d0,d1,d2,d3,s0,s1,s2,s3
	TCOL	\d0,\s0,\s1,\s2,\s3
	TCOL	\d1,\s1,\s2,\s3,\s0
	TCOL	\d2,\s2,\s3,\s0,\s1
	TCOL	\d3,\s3,\s0,\s1,\s2
	.endm

! last round: \d = rk ^ S[b0 \a] ^ S[b1 \b]<<8 ^ S[b2 \c]<<16 ^ S[b3 \e]<<24   (r11 = S-box)
	.macro	SCOL d,a,b,c,e
	mov.l	@r10+,\d
	extu.b	\a,r0
	mov.b	@(r0,r11),r1
	extu.b	r1,r1
	xor	r1,\d
	mov	\b,r0
	shlr8	r0
	extu.b	r0,r0
	mov.b	@(r0,r11),r1
	extu.b	r1,r1
	shll8	r1
	xor	r1,\d
	mov	\c,r0
	shlr16	r0
	extu.b	r0,r0
	mov.b	@(r0,r11),r1
	extu.b	r1,r1
	shll16	r1
	xor	r1,\d
	mov	\e,r0
	shlr16	r0
	shlr8	r0
	mov.b	@(r0,r11),r1
	shll16	r1
	shll8	r1
	xor	r1,\d
	.endm

! 32-bit byte swap \s -> \d
	.macro	BSWAP d,s
	swap.b	\s,\d
	swap.w	\d,\d
	swap.b	\d,\d
	.endm

! load one little-endian word from an unaligned pointer \p (post-incremented)
	.macro	LDU d,p
	mov.b	@\p+,\d
	extu.b	\d,\d
	mov.b	@\p+,r1
	extu.b	r1,r1
	shll8	r1
	or	r1,\d
	mov.b	@\p+,r1
	extu.b	r1,r1
	shll16	r1
	or	r1,\d
	mov.b	@\p+,r1
	shll16	r1
	shll8	r1
	or	r1,\d
	.endm

! store one little-endian word \w to bytes before \p (pre-decremented), high byte first
	.macro	STU w,p
	mov	\w,r1
	shlr16	r1
	shlr8	r1
	mov.b	r1,@-\p
	mov	\w,r1
	shlr16	r1
	mov.b	r1,@-\p
	mov	\w,r1
	shlr8	r1
	mov.b	r1,@-\p
	mov.b	\w,@-\p
	.endm

! one GHASH step: row = H[idx], acc ^= row, acc <<= 8 with reduction (r2..r5 = a..d)
	.macro	GSTEP
	mov	r0,r10
	add	r11,r10
	mov.l	@r10+,r1
	xor	r1,r2
	mov.l	@r10+,r1
	xor	r1,r3
	mov.l	@r10+,r1
	xor	r1,r4
	mov.l	@r10,r1
	xor	r1,r5
	mov	r5,r0
	shlr16	r0
	shlr8	r0
	shll8	r5
	mov	r4,r1
	shlr16	r1
	shlr8	r1
	or	r1,r5
	shll8	r4
	mov	r3,r1
	shlr16	r1
	shlr8	r1
	or	r1,r4
	shll8	r3
	mov	r2,r1
	shlr16	r1
	shlr8	r1
	or	r1,r3
	shll8	r2
	add	r0,r0
	mov.w	@(r0,r12),r1
	extu.w	r1,r1
	xor	r1,r2
	.endm

aa_gcm_blocks_sh4:
	mov.l	r8,@-r15
	mov.l	r9,@-r15
	mov.l	r10,@-r15
	mov.l	r11,@-r15
	mov.l	r12,@-r15
	mov.l	r13,@-r15
	mov.l	r14,@-r15
	add	#-12,r15
	mov.l	r5,@r15			! in
	mov.l	r6,@(4,r15)		! out
	mov.l	r7,@(8,r15)		! blocks left
	mov	r4,r13			! job
	mov	#-1,r14
	extu.b	r14,r14
	shll2	r14
	shll2	r14			! 0x0ff0
	tst	r7,r7
	bf	.Lblock
	bra	.Ldone
	nop

! bt/bf reach +-256 bytes only: the long loops close with bra (+-4 KiB)
.Lblock:
	! ---- counter + 1, AES input = y ^ rk[0..3] ----
	mov.l	@(0x18,r13),r2
	mov.l	@(0x1c,r13),r3
	mov.l	@(0x20,r13),r4
	mov.l	@(0x24,r13),r1
	BSWAP	r5,r1
	add	#1,r5
	BSWAP	r1,r5
	mov.l	r1,@(0x24,r13)
	mov	r1,r5
	mov.l	@r13,r10		! rk
	mov.l	@(0x0c,r13),r11		! ft
	mov.l	@r10+,r1
	xor	r1,r2
	mov.l	@r10+,r1
	xor	r1,r3
	mov.l	@r10+,r1
	xor	r1,r4
	mov.l	@r10+,r1
	xor	r1,r5
	mov.l	@(4,r13),r12		! nr
	shlr	r12
	add	#-1,r12			! (nr / 2) - 1 double rounds
.Lround:
	ROUND	r6,r7,r8,r9, r2,r3,r4,r5
	ROUND	r2,r3,r4,r5, r6,r7,r8,r9
	dt	r12
	bt	.Lrounds_done
	bra	.Lround
	nop
.Lrounds_done:
	ROUND	r6,r7,r8,r9, r2,r3,r4,r5
	mov.l	@(0x10,r13),r11		! S-box
	SCOL	r2,r6,r7,r8,r9
	SCOL	r3,r7,r8,r9,r6
	SCOL	r4,r8,r9,r6,r7
	SCOL	r5,r9,r6,r7,r8
	! r2..r5 = keystream e

	! ---- ciphertext c -> r6..r9 ----
	mov.l	@r15,r10		! in
	mov	r10,r0
	tst	#3,r0
	bf	.Lin_unaligned
	mov.l	@r10+,r6
	mov.l	@r10+,r7
	mov.l	@r10+,r8
	bra	.Lin_done
	mov.l	@r10+,r9
.Lin_unaligned:
	LDU	r6,r10
	LDU	r7,r10
	LDU	r8,r10
	LDU	r9,r10
.Lin_done:
	mov.l	r10,@r15

	! ---- out = c ^ e ----
	xor	r6,r2
	xor	r7,r3
	xor	r8,r4
	xor	r9,r5
	mov.l	@(4,r15),r10		! out
	mov	r10,r0
	tst	#3,r0
	bf	.Lout_unaligned
	mov.l	r2,@r10
	mov.l	r3,@(4,r10)
	mov.l	r4,@(8,r10)
	mov.l	r5,@(12,r10)
	bra	.Lout_done
	add	#16,r10
.Lout_unaligned:
	add	#16,r10
	mov	r10,r12
	STU	r5,r12
	STU	r4,r12
	STU	r3,r12
	STU	r2,r12
.Lout_done:
	mov.l	r10,@(4,r15)

	! ---- x = (x ^ c) * H ----
	mov.l	@(0x28,r13),r1
	xor	r1,r6
	mov.l	@(0x2c,r13),r1
	xor	r1,r7
	mov.l	@(0x30,r13),r1
	xor	r1,r8
	mov.l	@(0x34,r13),r1
	xor	r1,r9
	mov.l	@(0x08,r13),r11		! H
	mov.l	@(0x14,r13),r12		! last8
	mov	#0,r2
	mov	#0,r3
	mov	#0,r4
	mov	#0,r5
	IDX3	r9
	GSTEP
	IDX2	r9
	GSTEP
	IDX1	r9
	GSTEP
	IDX0	r9
	GSTEP
	IDX3	r8
	GSTEP
	IDX2	r8
	GSTEP
	IDX1	r8
	GSTEP
	IDX0	r8
	GSTEP
	IDX3	r7
	GSTEP
	IDX2	r7
	GSTEP
	IDX1	r7
	GSTEP
	IDX0	r7
	GSTEP
	IDX3	r6
	GSTEP
	IDX2	r6
	GSTEP
	IDX1	r6
	GSTEP
	IDX0	r6			! byte 0: xor only, no shift
	add	r11,r0
	mov.l	@r0+,r1
	xor	r1,r2
	mov.l	@r0+,r1
	xor	r1,r3
	mov.l	@r0+,r1
	xor	r1,r4
	mov.l	@r0,r1
	xor	r1,r5
	mov.l	r2,@(0x28,r13)
	mov.l	r3,@(0x2c,r13)
	mov.l	r4,@(0x30,r13)
	mov.l	r5,@(0x34,r13)

	mov.l	@(8,r15),r1
	dt	r1
	bt/s	.Ldone
	mov.l	r1,@(8,r15)
	bra	.Lblock
	nop

.Ldone:
	add	#12,r15
	mov.l	@r15+,r14
	mov.l	@r15+,r13
	mov.l	@r15+,r12
	mov.l	@r15+,r11
	mov.l	@r15+,r10
	mov.l	@r15+,r9
	rts
	mov.l	@r15+,r8

	.size	aa_gcm_blocks_sh4, .-aa_gcm_blocks_sh4
