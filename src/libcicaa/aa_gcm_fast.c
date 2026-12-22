/* Fast AES-GCM record decryption for the AA receive path (see aa_gcm_fast.h).
 *
 * The per-block work (counter, AES, GHASH, XOR) runs in one kernel over
 * whole 16-byte blocks with the session's own round keys and GHASH table
 * from mbedTLS. aa_gcm_blocks_c is the portable reference; on SH4 the
 * assembler kernel aa_gcm_blocks_sh4 replaces it once it reproduces
 * mbedTLS on a self-test at first use. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <string.h>
#include "aa_gcm_fast.h"
#include "mbedtls/gcm.h"
#include "mbedtls/aes.h"

/* GHASH reduction table of mbedTLS's 8-bit (large table) multiplication. */
const uint16_t aa_gcm_last8[256] = {
    0x0000, 0xc201, 0x8403, 0x4602, 0x0807, 0xca06, 0x8c04, 0x4e05,
    0x100e, 0xd20f, 0x940d, 0x560c, 0x1809, 0xda08, 0x9c0a, 0x5e0b,
    0x201c, 0xe21d, 0xa41f, 0x661e, 0x281b, 0xea1a, 0xac18, 0x6e19,
    0x3012, 0xf213, 0xb411, 0x7610, 0x3815, 0xfa14, 0xbc16, 0x7e17,
    0x4038, 0x8239, 0xc43b, 0x063a, 0x483f, 0x8a3e, 0xcc3c, 0x0e3d,
    0x5036, 0x9237, 0xd435, 0x1634, 0x5831, 0x9a30, 0xdc32, 0x1e33,
    0x6024, 0xa225, 0xe427, 0x2626, 0x6823, 0xaa22, 0xec20, 0x2e21,
    0x702a, 0xb22b, 0xf429, 0x3628, 0x782d, 0xba2c, 0xfc2e, 0x3e2f,
    0x8070, 0x4271, 0x0473, 0xc672, 0x8877, 0x4a76, 0x0c74, 0xce75,
    0x907e, 0x527f, 0x147d, 0xd67c, 0x9879, 0x5a78, 0x1c7a, 0xde7b,
    0xa06c, 0x626d, 0x246f, 0xe66e, 0xa86b, 0x6a6a, 0x2c68, 0xee69,
    0xb062, 0x7263, 0x3461, 0xf660, 0xb865, 0x7a64, 0x3c66, 0xfe67,
    0xc048, 0x0249, 0x444b, 0x864a, 0xc84f, 0x0a4e, 0x4c4c, 0x8e4d,
    0xd046, 0x1247, 0x5445, 0x9644, 0xd841, 0x1a40, 0x5c42, 0x9e43,
    0xe054, 0x2255, 0x6457, 0xa656, 0xe853, 0x2a52, 0x6c50, 0xae51,
    0xf05a, 0x325b, 0x7459, 0xb658, 0xf85d, 0x3a5c, 0x7c5e, 0xbe5f,
    0x00e1, 0xc2e0, 0x84e2, 0x46e3, 0x08e6, 0xcae7, 0x8ce5, 0x4ee4,
    0x10ef, 0xd2ee, 0x94ec, 0x56ed, 0x18e8, 0xdae9, 0x9ceb, 0x5eea,
    0x20fd, 0xe2fc, 0xa4fe, 0x66ff, 0x28fa, 0xeafb, 0xacf9, 0x6ef8,
    0x30f3, 0xf2f2, 0xb4f0, 0x76f1, 0x38f4, 0xfaf5, 0xbcf7, 0x7ef6,
    0x40d9, 0x82d8, 0xc4da, 0x06db, 0x48de, 0x8adf, 0xccdd, 0x0edc,
    0x50d7, 0x92d6, 0xd4d4, 0x16d5, 0x58d0, 0x9ad1, 0xdcd3, 0x1ed2,
    0x60c5, 0xa2c4, 0xe4c6, 0x26c7, 0x68c2, 0xaac3, 0xecc1, 0x2ec0,
    0x70cb, 0xb2ca, 0xf4c8, 0x36c9, 0x78cc, 0xbacd, 0xfccf, 0x3ece,
    0x8091, 0x4290, 0x0492, 0xc693, 0x8896, 0x4a97, 0x0c95, 0xce94,
    0x909f, 0x529e, 0x149c, 0xd69d, 0x9898, 0x5a99, 0x1c9b, 0xde9a,
    0xa08d, 0x628c, 0x248e, 0xe68f, 0xa88a, 0x6a8b, 0x2c89, 0xee88,
    0xb083, 0x7282, 0x3480, 0xf681, 0xb884, 0x7a85, 0x3c87, 0xfe86,
    0xc0a9, 0x02a8, 0x44aa, 0x86ab, 0xc8ae, 0x0aaf, 0x4cad, 0x8eac,
    0xd0a7, 0x12a6, 0x54a4, 0x96a5, 0xd8a0, 0x1aa1, 0x5ca3, 0x9ea2,
    0xe0b5, 0x22b4, 0x64b6, 0xa6b7, 0xe8b2, 0x2ab3, 0x6cb1, 0xaeb0,
    0xf0bb, 0x32ba, 0x74b8, 0xb6b9, 0xf8bc, 0x3abd, 0x7cbf, 0xbebe
};
uint32_t aa_gcm_ft[256][4];
uint8_t aa_gcm_fsb[256];

#define XTIME(x) ((uint8_t)(((x) << 1) ^ (((x) & 0x80) ? 0x1b : 0)))
static void gen_tables(void)
{
    uint8_t pow[256], log[256], x, y, z;
    int i;
    for (i = 0, x = 1; i < 256; i++) { pow[i] = x; log[x] = (uint8_t)i; x ^= XTIME(x); }
    aa_gcm_fsb[0] = 0x63;
    for (i = 1; i < 256; i++) {
        x = pow[255 - log[i]];
        y = x; y = (uint8_t)((y << 1) | (y >> 7));
        x ^= y; y = (uint8_t)((y << 1) | (y >> 7));
        x ^= y; y = (uint8_t)((y << 1) | (y >> 7));
        x ^= y; y = (uint8_t)((y << 1) | (y >> 7));
        aa_gcm_fsb[i] = (uint8_t)(x ^ y ^ 0x63);
    }
    for (i = 0; i < 256; i++) {
        uint32_t t;
        x = aa_gcm_fsb[i]; y = XTIME(x); z = (uint8_t)(y ^ x);
        t = (uint32_t)y ^ ((uint32_t)x << 8) ^ ((uint32_t)x << 16) ^ ((uint32_t)z << 24);
        aa_gcm_ft[i][0] = t;
        aa_gcm_ft[i][1] = t << 8 | t >> 24;
        aa_gcm_ft[i][2] = t << 16 | t >> 16;
        aa_gcm_ft[i][3] = t << 24 | t >> 8;
    }
}

static uint32_t ld32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t bswap(uint32_t v) { return v >> 24 | (v >> 8 & 0xff00) | (v << 8 & 0xff0000) | v << 24; }

#define B0(v) ((v) & 0xff)
#define B1(v) ((v) >> 8 & 0xff)
#define B2(v) ((v) >> 16 & 0xff)
#define B3(v) ((v) >> 24)
static void aes_enc(const aa_gcm_job *j, const uint32_t in[4], uint32_t out[4])
{
    const uint32_t *rk = j->rk;
    uint32_t x0 = in[0] ^ rk[0], x1 = in[1] ^ rk[1], x2 = in[2] ^ rk[2], x3 = in[3] ^ rk[3], y0, y1, y2, y3;
    int r;
    rk += 4;
    for (r = 1; r < j->nr; r++, rk += 4) {
        y0 = rk[0] ^ aa_gcm_ft[B0(x0)][0] ^ aa_gcm_ft[B1(x1)][1] ^ aa_gcm_ft[B2(x2)][2] ^ aa_gcm_ft[B3(x3)][3];
        y1 = rk[1] ^ aa_gcm_ft[B0(x1)][0] ^ aa_gcm_ft[B1(x2)][1] ^ aa_gcm_ft[B2(x3)][2] ^ aa_gcm_ft[B3(x0)][3];
        y2 = rk[2] ^ aa_gcm_ft[B0(x2)][0] ^ aa_gcm_ft[B1(x3)][1] ^ aa_gcm_ft[B2(x0)][2] ^ aa_gcm_ft[B3(x1)][3];
        y3 = rk[3] ^ aa_gcm_ft[B0(x3)][0] ^ aa_gcm_ft[B1(x0)][1] ^ aa_gcm_ft[B2(x1)][2] ^ aa_gcm_ft[B3(x2)][3];
        x0 = y0; x1 = y1; x2 = y2; x3 = y3;
    }
    out[0] = rk[0] ^ aa_gcm_fsb[B0(x0)] ^ (uint32_t)aa_gcm_fsb[B1(x1)] << 8 ^ (uint32_t)aa_gcm_fsb[B2(x2)] << 16 ^ (uint32_t)aa_gcm_fsb[B3(x3)] << 24;
    out[1] = rk[1] ^ aa_gcm_fsb[B0(x1)] ^ (uint32_t)aa_gcm_fsb[B1(x2)] << 8 ^ (uint32_t)aa_gcm_fsb[B2(x3)] << 16 ^ (uint32_t)aa_gcm_fsb[B3(x0)] << 24;
    out[2] = rk[2] ^ aa_gcm_fsb[B0(x2)] ^ (uint32_t)aa_gcm_fsb[B1(x3)] << 8 ^ (uint32_t)aa_gcm_fsb[B2(x0)] << 16 ^ (uint32_t)aa_gcm_fsb[B3(x1)] << 24;
    out[3] = rk[3] ^ aa_gcm_fsb[B0(x3)] ^ (uint32_t)aa_gcm_fsb[B1(x0)] << 8 ^ (uint32_t)aa_gcm_fsb[B2(x1)] << 16 ^ (uint32_t)aa_gcm_fsb[B3(x2)] << 24;
}

/* X = (X ^ blk) * H, all as little-endian words of the GCM byte strings. */
static void ghash(const aa_gcm_job *j, uint32_t x[4], const uint32_t blk[4])
{
    uint32_t v[4], a = 0, b = 0, c = 0, d = 0, rem;
    const uint32_t *row;
    int i;
    v[0] = x[0] ^ blk[0]; v[1] = x[1] ^ blk[1]; v[2] = x[2] ^ blk[2]; v[3] = x[3] ^ blk[3];
    for (i = 15; i > 0; --i) {
        row = j->h + 4 * (v[i >> 2] >> 8 * (i & 3) & 0xff);
        a ^= row[0]; b ^= row[1]; c ^= row[2]; d ^= row[3];
        rem = d >> 24;
        d = d << 8 | c >> 24;
        c = c << 8 | b >> 24;
        b = b << 8 | a >> 24;
        a = a << 8 ^ aa_gcm_last8[rem];
    }
    row = j->h + 4 * (v[0] & 0xff);
    x[0] = a ^ row[0]; x[1] = b ^ row[1]; x[2] = c ^ row[2]; x[3] = d ^ row[3];
}

void aa_gcm_blocks_c(aa_gcm_job *j, const uint8_t *in, uint8_t *out, size_t nblocks)
{
    uint32_t c[4], e[4];
    while (nblocks--) {
        j->y[3] = bswap(bswap(j->y[3]) + 1);
        aes_enc(j, j->y, e);
        c[0] = ld32(in); c[1] = ld32(in + 4); c[2] = ld32(in + 8); c[3] = ld32(in + 12);
        ghash(j, j->x, c);
        st32(out, c[0] ^ e[0]); st32(out + 4, c[1] ^ e[1]);
        st32(out + 8, c[2] ^ e[2]); st32(out + 12, c[3] ^ e[3]);
        in += 16; out += 16;
    }
}

static aa_gcm_blocks_fn g_blocks;
static const char *g_kernel = "none";
const char *aa_gcm_kernel(void) { return g_kernel; }

static int job_init(aa_gcm_job *j, const mbedtls_gcm_context *g)
{
    const mbedtls_aes_context *aes;
    if (g->acceleration != 1) return -1;   /* MBEDTLS_GCM_ACC_LARGETABLE (private to gcm.c) */
    if (g->block_cipher_ctx.id != MBEDTLS_BLOCK_CIPHER_ID_AES) return -1;
    aes = &g->block_cipher_ctx.ctx.aes;
    if (aes->nr != 10 && aes->nr != 12 && aes->nr != 14) return -1;
    j->rk = aes->buf + aes->rk_offset;
    j->nr = aes->nr;
    j->h = (const uint32_t *)g->H;
    j->ft = &aa_gcm_ft[0][0];
    j->fsb = aa_gcm_fsb;
    j->last8 = aa_gcm_last8;
    return 0;
}

int aa_gcm_fast_decrypt(const mbedtls_gcm_context *g, const uint8_t iv[12],
                        const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t len,
                        const uint8_t tag[16], uint8_t *out)
{
    aa_gcm_job j;
    uint32_t ek0[4], t[4], blk[4];
    uint8_t pad[16];
    size_t full = len & ~(size_t)15, i;
    unsigned diff = 0;
    if (!g_blocks || aadlen > 16 || job_init(&j, g)) return AA_GCM_FAST_UNSUPPORTED;
    j.y[0] = ld32(iv); j.y[1] = ld32(iv + 4); j.y[2] = ld32(iv + 8); j.y[3] = 0x01000000u;
    aes_enc(&j, j.y, ek0);
    j.x[0] = j.x[1] = j.x[2] = j.x[3] = 0;
    if (aadlen) {
        memset(pad, 0, 16); memcpy(pad, aad, aadlen);
        blk[0] = ld32(pad); blk[1] = ld32(pad + 4); blk[2] = ld32(pad + 8); blk[3] = ld32(pad + 12);
        ghash(&j, j.x, blk);
    }
    if (full) g_blocks(&j, in, out, full >> 4);
    if (len > full) {
        uint32_t e[4]; uint8_t eb[16];
        j.y[3] = bswap(bswap(j.y[3]) + 1);
        aes_enc(&j, j.y, e);
        st32(eb, e[0]); st32(eb + 4, e[1]); st32(eb + 8, e[2]); st32(eb + 12, e[3]);
        memset(pad, 0, 16); memcpy(pad, in + full, len - full);
        blk[0] = ld32(pad); blk[1] = ld32(pad + 4); blk[2] = ld32(pad + 8); blk[3] = ld32(pad + 12);
        ghash(&j, j.x, blk);
        for (i = full; i < len; i++) out[i] = in[i] ^ eb[i - full];
    }
    /* lengths in bits, 64-bit big-endian each */
    blk[0] = 0; blk[1] = bswap((uint32_t)aadlen << 3);
    blk[2] = bswap((uint32_t)((uint64_t)len >> 29)); blk[3] = bswap((uint32_t)len << 3);
    ghash(&j, j.x, blk);
    t[0] = j.x[0] ^ ek0[0]; t[1] = j.x[1] ^ ek0[1]; t[2] = j.x[2] ^ ek0[2]; t[3] = j.x[3] ^ ek0[3];
    for (i = 0; i < 16; i++) diff |= (unsigned)(tag[i] ^ (uint8_t)(t[i >> 2] >> 8 * (i & 3)));
    if (diff) { memset(out, 0, len); return AA_GCM_FAST_BAD_MAC; }
    return 0;
}

/* Compare a kernel with mbedTLS on a few odd sizes, both key lengths. */
static int kernel_ok(aa_gcm_blocks_fn k)
{
    static uint8_t p[16 * 37 + 5], c[sizeof p], d[sizeof p];
    uint8_t key[32], iv[12], aad[13], tag[16];
    static const size_t sizes[] = { 1, 16, 17, 255, 16 * 37 + 5 };
    unsigned bits, s, i;
    aa_gcm_blocks_fn keep = g_blocks;
    int bad = 0;
    g_blocks = k;
    for (i = 0; i < sizeof p; i++) p[i] = (uint8_t)(i * 151 + 7);
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 31 + 3);
    for (i = 0; i < 12; i++) iv[i] = (uint8_t)(i * 17 + 1);
    for (i = 0; i < 13; i++) aad[i] = (uint8_t)(i * 5 + 9);
    for (bits = 128; bits <= 256 && !bad; bits += 128) {
        mbedtls_gcm_context g;
        mbedtls_gcm_init(&g);
        if (mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, bits)) bad = 1;
        for (s = 0; s < sizeof sizes / sizeof *sizes && !bad; s++) {
            iv[11] = (uint8_t)s;
            if (mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, sizes[s], iv, 12, aad, 13, p, c, 16, tag) ||
                aa_gcm_fast_decrypt(&g, iv, aad, 13, c, sizes[s], tag, d) || memcmp(d, p, sizes[s])) bad = 1;
            tag[0] ^= 1;
            if (!bad && aa_gcm_fast_decrypt(&g, iv, aad, 13, c, sizes[s], tag, d) != AA_GCM_FAST_BAD_MAC) bad = 1;
        }
        mbedtls_gcm_free(&g);
    }
    g_blocks = keep;
    return !bad;
}

int aa_gcm_fast_init(void)
{
    static int done;
    if (done) return g_blocks ? 0 : -1;
    done = 1;
    gen_tables();
#if defined(AA_GCM_SH4_ASM)
    if (kernel_ok(aa_gcm_blocks_sh4)) { g_blocks = aa_gcm_blocks_sh4; g_kernel = "sh4-asm"; return 0; }
    g_kernel = "c (sh4-asm failed the self-test)";
#endif
    if (kernel_ok(aa_gcm_blocks_c)) {
        g_blocks = aa_gcm_blocks_c;
#if !defined(AA_GCM_SH4_ASM)
        g_kernel = "c";
#endif
        return 0;
    }
    g_kernel = "mbedtls (fast path failed the self-test)";
    return -1;
}
