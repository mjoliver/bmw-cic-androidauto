/* Direct TLS 1.2 AES-GCM application-data decryption (see aa_tls_rx.h).
 *
 * mbedtls_ssl_read() copies every record twice: BIO -> in_buf, then
 * in_buf -> caller after decrypting in place. This path decrypts a record
 * straight from the received USB frame into the message buffer with the
 * session's own GCM context and keeps mbedTLS's record counter in step,
 * so mbedtls_ssl_read() can take over again at any record boundary. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <string.h>
#include "aa_tls_rx.h"
#include "aa_gcm_fast.h"
#include "mbedtls/ssl.h"
#include "mbedtls/gcm.h"
#include "ssl_misc.h"

#define REC_HDR 5
#define EXPLICIT_IV 8
#define TAG 16

/* Only an idle, established AES-GCM session qualifies: no record or
 * application data half-way through mbedTLS's own buffers. */
static mbedtls_gcm_context *direct_gcm(mbedtls_ssl_context *ssl)
{
    mbedtls_ssl_transform *t;
    if (!mbedtls_ssl_is_handshake_over(ssl)) return NULL;
    if (ssl->tls_version != MBEDTLS_SSL_VERSION_TLS1_2) return NULL;
    /* in_msglen may still describe the last, fully consumed record: mbedTLS
     * drops it lazily on the next read, which is what check_pending sees. */
    if (ssl->in_left || mbedtls_ssl_check_pending(ssl)) return NULL;
    t = ssl->transform_in;
    if (!t || t->ivlen != 12 || t->fixed_ivlen != 4 || t->taglen != TAG || t->maclen) return NULL;
    if (mbedtls_cipher_get_cipher_mode(&t->cipher_ctx_dec) != MBEDTLS_MODE_GCM) return NULL;
    return (mbedtls_gcm_context *)t->cipher_ctx_dec.cipher_ctx;
}

int aa_tls_rx_direct(mbedtls_ssl_context *ssl, const unsigned char *in, size_t n,
                     unsigned char *out, size_t cap, size_t *outn, size_t *used)
{
    mbedtls_gcm_context *g = direct_gcm(ssl);
    size_t o = 0, w = 0;
    int fast = aa_gcm_fast_init() == 0;
    *outn = *used = 0;
    if (!g) return AA_TLS_RX_FALLBACK;
    while (n - o >= REC_HDR) {
        const unsigned char *r = in + o;
        size_t len = ((size_t)r[3] << 8) | r[4], plen;
        unsigned char nonce[12], aad[13];
        int i, rc;
        /* Anything but a whole application-data record goes to mbedTLS
         * (alerts, renegotiation, a record split across USB frames). */
        if (r[0] != MBEDTLS_SSL_MSG_APPLICATION_DATA || r[1] != 3 || r[2] != 3) break;
        if (len < EXPLICIT_IV + TAG + 1 || len > MBEDTLS_SSL_IN_CONTENT_LEN + 256) break;
        if (n - o < REC_HDR + len) break;
        plen = len - EXPLICIT_IV - TAG;
        if (plen > cap - w) return AA_TLS_RX_OVERFLOW;
        memcpy(nonce, ssl->transform_in->iv_dec, 4);
        memcpy(nonce + 4, r + REC_HDR, EXPLICIT_IV);
        memcpy(aad, ssl->in_ctr, 8);
        aad[8] = r[0]; aad[9] = r[1]; aad[10] = r[2];
        aad[11] = (unsigned char)(plen >> 8); aad[12] = (unsigned char)plen;
        if (fast)
            rc = aa_gcm_fast_decrypt(g, nonce, aad, 13, r + REC_HDR + EXPLICIT_IV, plen,
                                     r + REC_HDR + EXPLICIT_IV + plen, out + w);
        else
            rc = mbedtls_gcm_auth_decrypt(g, plen, nonce, 12, aad, 13,
                                          r + REC_HDR + EXPLICIT_IV + plen, TAG,
                                          r + REC_HDR + EXPLICIT_IV, out + w);
        if (rc) { *outn = w; *used = o; return AA_TLS_RX_BAD_MAC; }
        for (i = 8; i > 0; i--) if (++ssl->in_ctr[i - 1]) break;
        w += plen;
        o += REC_HDR + len;
    }
    *outn = w;
    *used = o;
    return 0;
}
