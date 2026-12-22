#ifndef AA_TLS_RX_H
#define AA_TLS_RX_H
#include <stddef.h>
#include "mbedtls/ssl.h"

enum { AA_TLS_RX_FALLBACK = 1, AA_TLS_RX_OVERFLOW = -1, AA_TLS_RX_BAD_MAC = -2 };

/* Decrypt whole TLS 1.2 AES-GCM application-data records from in[0..n)
 * straight into out[0..cap). Stops at the first record it cannot take
 * whole; the caller hands the rest of in (from used) to mbedtls_ssl_read().
 * Returns 0 (possibly *used == 0), AA_TLS_RX_FALLBACK when the session
 * state needs mbedTLS, or a negative error (outn and used: done so far). */
int aa_tls_rx_direct(mbedtls_ssl_context *ssl, const unsigned char *in, size_t n,
                     unsigned char *out, size_t cap, size_t *outn, size_t *used);

#endif
