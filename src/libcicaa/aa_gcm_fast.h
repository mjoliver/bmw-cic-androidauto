#ifndef AA_GCM_FAST_H
#define AA_GCM_FAST_H
#include <stddef.h>
#include <stdint.h>
#include "mbedtls/gcm.h"

enum { AA_GCM_FAST_UNSUPPORTED = 1, AA_GCM_FAST_BAD_MAC = -2 };

/* Block kernel state. Layout is fixed: the SH4 assembler uses these offsets. */
typedef struct {
    const uint32_t *rk;   /* 0x00 AES encryption round keys (mbedTLS) */
    int nr;               /* 0x04 rounds: 10, 12 or 14 */
    const uint32_t *h;    /* 0x08 GHASH table, 256 x 4 words (mbedTLS large table) */
    const uint32_t *ft;   /* 0x0c AES T-tables interleaved: entry i = T0..T3[i] */
    const uint8_t *fsb;   /* 0x10 AES S-box */
    const uint16_t *last8;/* 0x14 GHASH reduction table */
    uint32_t y[4];        /* 0x18 counter block, little-endian words */
    uint32_t x[4];        /* 0x28 GHASH accumulator, little-endian words */
} aa_gcm_job;
typedef void (*aa_gcm_blocks_fn)(aa_gcm_job *j, const uint8_t *in, uint8_t *out, size_t nblocks);

extern const uint16_t aa_gcm_last8[256];
extern uint32_t aa_gcm_ft[256][4];
extern uint8_t aa_gcm_fsb[256];

/* For each 16-byte block: counter + 1, AES, GHASH of the ciphertext, XOR. */
void aa_gcm_blocks_c(aa_gcm_job *j, const uint8_t *in, uint8_t *out, size_t nblocks);
#if defined(AA_GCM_SH4_ASM)
void aa_gcm_blocks_sh4(aa_gcm_job *j, const uint8_t *in, uint8_t *out, size_t nblocks);
#endif

/* Tables and kernel choice; the assembler kernel only after it matches
 * mbedTLS. 0 ready, -1 the fast path is off (use mbedTLS). */
int aa_gcm_fast_init(void);
const char *aa_gcm_kernel(void);

/* AES-GCM authenticated decryption with the key set in g (12-byte IV,
 * AAD <= 16 bytes, 16-byte tag), in and out may not overlap except in == out.
 * 0 ok, AA_GCM_FAST_BAD_MAC (out zeroed), AA_GCM_FAST_UNSUPPORTED. */
int aa_gcm_fast_decrypt(const mbedtls_gcm_context *g, const uint8_t iv[12],
                        const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t len,
                        const uint8_t tag[16], uint8_t *out);
#endif
