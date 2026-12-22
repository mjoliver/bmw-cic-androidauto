"""Direct GCM record decryption against a real in-memory TLS 1.2 session.

Builds the project's mbedTLS config (patched gcm.c), runs a client/server
handshake through memory, then feeds the server's records to the client the
way read_msg does: whole records via aa_tls_rx_direct, a record split over two
frames via mbedtls_ssl_read, then back to the direct path. Checks plaintext,
the shared record counter, a tampered tag, and times both paths (host only).
"""
from tempfile import TemporaryDirectory
from pathlib import Path
import os
import subprocess
import build

root = Path(__file__).resolve().parents[1]
m = Path(os.environ.get('MBEDTLS_DIR', root / 'third_party/mbedtls')).resolve()
if not (m / 'library/gcm.c').exists():
    raise SystemExit('Set MBEDTLS_DIR to mbed TLS 3.6.7')

code = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "test/certs.h"
#include "aa_tls_rx.h"
#include "aa_gcm_fast.h"

typedef struct { unsigned char b[4 << 20]; size_t r, w; } pipe_t;
static pipe_t c2s, s2c;
typedef struct { pipe_t *tx, *rx; } end_t;
static end_t cend = { &c2s, &s2c }, send_ = { &s2c, &c2s };
static int pput(pipe_t *q, const unsigned char *b, size_t n) { assert(q->w + n <= sizeof q->b); memcpy(q->b + q->w, b, n); q->w += n; return (int)n; }
static int psend(void *p, const unsigned char *b, size_t n) { return pput(((end_t *)p)->tx, b, n); }
static int precv(void *p, unsigned char *b, size_t n) {
    pipe_t *q = ((end_t *)p)->rx; size_t av = q->w - q->r; if (!av) return MBEDTLS_ERR_SSL_WANT_READ;
    if (n > av) n = av; memcpy(b, q->b + q->r, n); q->r += n; return (int)n; }
static int ent(void *d, unsigned char *o, size_t n) { static unsigned x = 1; (void)d;
    while (n--) { x = x * 1103515245u + 12345u; *o++ = (unsigned char)(x >> 16); } return 0; }

static mbedtls_ssl_context cli, srv;
static unsigned char msg[1 << 18];

/* Encrypt one record from the server; returns its bytes in s2c. */
static size_t record(const unsigned char *p, size_t n) {
    size_t w0 = s2c.w; assert(mbedtls_ssl_write(&srv, p, n) == (int)n); return s2c.w - w0; }

/* Client side of read_msg: direct first, rest through mbedTLS from s2c. */
static size_t feed(const unsigned char *in, size_t n, unsigned char *out, size_t cap, int *direct) {
    size_t outn = 0, used = 0, got = 0; int r;
    if (s2c.r == s2c.w) {
        r = aa_tls_rx_direct(&cli, in, n, out, cap, &outn, &used);
        assert(r >= 0);
        got = outn; *direct += used > 0;
    }
    s2c.r = s2c.w = 0;
    pput(&s2c, in + used, n - used);
    while ((r = mbedtls_ssl_read(&cli, out + got, cap - got)) > 0) got += (size_t)r;
    assert(r == MBEDTLS_ERR_SSL_WANT_READ);
    if (s2c.r == s2c.w) s2c.r = s2c.w = 0;
    return got;
}

int main(void) {
    mbedtls_ssl_config cc, sc; mbedtls_ctr_drbg_context drbg; mbedtls_x509_crt crt; mbedtls_pk_context key;
    static unsigned char wire[1 << 18], plain[1 << 18], out[1 << 18];
    size_t i, n, total, got; int rc, direct = 0;
    mbedtls_ctr_drbg_init(&drbg); assert(!mbedtls_ctr_drbg_seed(&drbg, ent, NULL, NULL, 0));
    mbedtls_x509_crt_init(&crt); mbedtls_pk_init(&key);
    assert(!mbedtls_x509_crt_parse(&crt, (const unsigned char *)mbedtls_test_srv_crt_rsa, mbedtls_test_srv_crt_rsa_len));
    assert(!mbedtls_pk_parse_key(&key, (const unsigned char *)mbedtls_test_srv_key_rsa, mbedtls_test_srv_key_rsa_len,
                                 NULL, 0, mbedtls_ctr_drbg_random, &drbg));
    mbedtls_ssl_config_init(&cc); mbedtls_ssl_config_init(&sc);
    assert(!mbedtls_ssl_config_defaults(&cc, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT));
    assert(!mbedtls_ssl_config_defaults(&sc, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT));
    { static const int suites[] = { MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0 };
      mbedtls_ssl_conf_ciphersuites(&cc, suites); }
    mbedtls_ssl_conf_authmode(&cc, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&cc, mbedtls_ctr_drbg_random, &drbg); mbedtls_ssl_conf_rng(&sc, mbedtls_ctr_drbg_random, &drbg);
    assert(!mbedtls_ssl_conf_own_cert(&sc, &crt, &key));
    mbedtls_ssl_init(&cli); mbedtls_ssl_init(&srv);
    assert(!mbedtls_ssl_setup(&cli, &cc)); assert(!mbedtls_ssl_setup(&srv, &sc));
    mbedtls_ssl_set_bio(&cli, &cend, psend, precv, NULL); mbedtls_ssl_set_bio(&srv, &send_, psend, precv, NULL);
    for (i = 0; i < 100 && !(mbedtls_ssl_is_handshake_over(&cli) && mbedtls_ssl_is_handshake_over(&srv)); i++) {
        rc = mbedtls_ssl_handshake(&cli); if (rc && rc != MBEDTLS_ERR_SSL_WANT_READ) fprintf(stderr, "cli -0x%04x\n", -rc); assert(!rc || rc == MBEDTLS_ERR_SSL_WANT_READ);
        rc = mbedtls_ssl_handshake(&srv); if (rc && rc != MBEDTLS_ERR_SSL_WANT_READ) fprintf(stderr, "srv -0x%04x\n", -rc); assert(!rc || rc == MBEDTLS_ERR_SSL_WANT_READ);
    }
    assert(mbedtls_ssl_is_handshake_over(&cli));
    printf("suite %s\n", mbedtls_ssl_get_ciphersuite(&cli));
    assert(s2c.r == s2c.w); s2c.r = s2c.w = 0;

    for (i = 0; i < sizeof plain; i++) plain[i] = (unsigned char)(i * 7 + (i >> 9));
    /* 1: one whole record per frame, several sizes. */
    { static const size_t sz[] = { 1, 2, 15, 16, 17, 1000, 16382, 16384 };
      for (i = 0; i < 8; i++) {
          n = record(plain, sz[i]); memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0;
          got = feed(wire, n, out, sizeof out, &direct);
          assert(got == sz[i] && !memcmp(out, plain, got)); } }
    assert(direct == 8);
    /* 2: three records in one frame. */
    total = 0; n = 0;
    n += record(plain, 5000); n += record(plain + 5000, 16384); n += record(plain + 21384, 333);
    memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0;
    got = feed(wire, n, out, sizeof out, &direct);
    assert(got == 21717 && !memcmp(out, plain, got));
    /* 3: a record split across two frames, followed by a whole one: the
       remainder and the following record go through mbedTLS, then direct again. */
    n = record(plain, 9000); n += record(plain + 9000, 700);
    memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0;
    got = feed(wire, 4000, out, sizeof out, &direct);
    assert(got == 0);
    got = feed(wire + 4000, n - 4000, out, sizeof out, &direct);
    assert(got == 9700 && !memcmp(out, plain, got));
    i = direct;
    n = record(plain + 1, 16384); memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0;
    got = feed(wire, n, out, sizeof out, &direct);
    assert(got == 16384 && !memcmp(out, plain + 1, got) && direct == (int)i + 1);
    /* 4: output too small, then a tampered tag. */
    n = record(plain, 100); memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0;
    { size_t o, u; assert(aa_tls_rx_direct(&cli, wire, n, out, 99, &o, &u) == AA_TLS_RX_OVERFLOW);
      assert(aa_tls_rx_direct(&cli, wire, n, out, 100, &o, &u) == 0 && o == 100 && u == n);
      n = record(plain, 100); memcpy(wire, s2c.b, n); s2c.r = s2c.w = 0; wire[n - 1] ^= 1;
      assert(aa_tls_rx_direct(&cli, wire, n, out, sizeof out, &o, &u) == AA_TLS_RX_BAD_MAC && u == 0); }
    printf("kernel %s\n", aa_gcm_kernel());
    assert(!strcmp(aa_gcm_kernel(), "c"));
    printf("PASS direct GCM: whole, batched, split-to-mbedTLS-and-back, overflow, bad tag\n");

    /* Host timing only (not SH4): 200 pre-encrypted 16 KiB records per path. The
       tampered record above was never consumed, so step the client counter past it. */
    { static unsigned char batch[200 * 16500]; size_t len[200], off, o, u; clock_t t; int k; double td, tm;
      for (k = 8; k > 0; k--) if (++cli.MBEDTLS_PRIVATE(in_ctr)[k - 1]) break;
      for (off = 0, k = 0; k < 200; k++) { len[k] = record(plain, 16384); memcpy(batch + off, s2c.b, len[k]); off += len[k]; s2c.r = s2c.w = 0; }
      t = clock();
      for (off = 0, k = 0; k < 200; off += len[k++])
          assert(aa_tls_rx_direct(&cli, batch + off, len[k], out, sizeof out, &o, &u) == 0 && o == 16384);
      td = (double)(clock() - t);
      for (off = 0, k = 0; k < 200; k++) { len[k] = record(plain, 16384); memcpy(batch + off, s2c.b, len[k]); off += len[k]; s2c.r = s2c.w = 0; }
      pput(&s2c, batch, off);
      t = clock();
      for (k = 0; k < 200; k++) assert(mbedtls_ssl_read(&cli, out, sizeof out) == 16384);
      tm = (double)(clock() - t);
      printf("host decrypt 16 KiB: direct %.1f us, mbedtls_ssl_read %.1f us\n",
             1e6 * td / CLOCKS_PER_SEC / 200, 1e6 * tm / CLOCKS_PER_SEC / 200); }
    return 0;
}
'''

with TemporaryDirectory() as tmp:
    t = Path(tmp)
    patched = build.patched_sources(t, m)
    (t / 't.c').write_text(code)
    lib = [patched.get(f.name, f) for f in sorted((m / 'library').glob('*.c'))
           if f.name not in ('net_sockets.c', 'timing.c')]
    cfg = root / 'src/libcicaa'
    # The project config has no platform entropy: the test seeds the DRBG itself.
    subprocess.run(['gcc', '-std=c99', '-O2', '-w', '-static', '-I' + str(cfg), '-I' + str(m / 'include'),
                    '-I' + str(m / 'library'), '-I' + str(m / 'tests/include'),
                    '-DMBEDTLS_CONFIG_FILE=<cicaa_config.h>', 't.c', str(cfg / 'aa_tls_rx.c'), str(cfg / 'aa_gcm_fast.c'),
                    str(m / 'tests/src/certs.c'), *map(str, lib), '-o', 't.exe'] + (['-lws2_32'] if os.name == 'nt' else []), cwd=t, check=True, capture_output=True)
    subprocess.run([t / 't.exe'], check=True)
