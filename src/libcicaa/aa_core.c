/* Android Auto head-unit protocol core v13 (isolated adapter trial) - see aa_core.h. mbedTLS 3.6.7.
 *
 * Message layer as implemented by the open-source aasdk/openauto head units [I]:
 *  - Each frame payload is encrypted separately (TLS application data) once
 *    AUTH_COMPLETE is sent; multi-frame messages are FIRST (+u32 total) /
 *    MIDDLE / LAST, decrypted per frame and concatenated.
 *  - flags 0x04 (CONTROL) marks channel-control messages (channel open) on
 *    service channels; messages on channel 0 do not use it.
 * Channels declared here (openauto numbering): 1 input, 2 sensor, 3 video.
 * PCM media/speech/system channels use a bounded diagnostic sink (no speakers).
 * Video payloads are written raw to the dump file (Annex-B H.264 expected).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include "aa_core.h"
#include "aa_video.h"
#ifndef CICAA_HOST_TEST
#include "aa_usb.h"
#endif
#include "aap_paths.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/error.h"
#include "aa_tls_rx.h"
#include "aa_gcm_fast.h"
#include "aa_night.h"

enum { CH_CONTROL = 0, CH_INPUT = 1, CH_SENSOR = 2, CH_VIDEO = 3, CH_MEDIA_STATUS = 8 };
enum { F_FIRST = 1, F_LAST = 2, F_COMPLETE = 3, F_CONTROL = 4, F_ENC = 8 };
enum { M_VER_REQ = 1, M_VER_RESP = 2, M_SSL = 3, M_AUTH = 4, M_SD_REQ = 5, M_SD_RESP = 6,
       M_CH_OPEN_REQ = 7, M_CH_OPEN_RESP = 8, M_PING_REQ = 0x0b, M_PING_RESP = 0x0c,
       M_NAV_FOCUS_REQ = 0x0d, M_NAV_FOCUS_RESP = 0x0e, M_SHUTDOWN_REQ = 0x0f, M_SHUTDOWN_RESP = 0x10,
       M_AUDIO_FOCUS_REQ = 0x12, M_AUDIO_FOCUS_RESP = 0x13 };
/* service-channel message ids */
enum { AV_MEDIA_TS = 0x0000, AV_MEDIA = 0x0001, AV_SETUP_REQ = 0x8000, AV_START = 0x8001,
       AV_STOP = 0x8002, AV_SETUP_RESP = 0x8003, AV_ACK = 0x8004, AV_VIDEO_FOCUS_REQ = 0x8007,
       AV_VIDEO_FOCUS_IND = 0x8008,
       SENSOR_START_REQ = 0x8001, SENSOR_START_RESP = 0x8002, SENSOR_EVENT = 0x8003,
       INPUT_BINDING_REQ = 0x8002, INPUT_BINDING_RESP = 0x8003,
       MEDIA_PLAYBACK_STATUS = 0x8001, MEDIA_PLAYBACK_META = 0x8003 };

#define RXCAP 262144
/* Largest USB frame: 8-byte header + 16-bit payload length. rx is consumed by
 * advancing rxr; the unread tail is moved to the front only when less than
 * one such frame (plus one 16 KiB URB) still fits behind it. */
#define RX_FRAME_MAX (8 + 65535)
#define RX_COMPACT_AT (RX_FRAME_MAX + 16384)
typedef struct {
    aa_transport_t *t;
    aa_log_fn lg;
    mbedtls_ssl_context *ssl;       /* set after TLS: frames then encrypted */
    int enc;
    unsigned char rx[RXCAP]; size_t rxr, rxn;   /* unread bytes: rx[rxr .. rxr+rxn) */
    unsigned char single[65536], *msg;
    size_t msgn;
    /* Only fragmented streams need storage beyond one read_msg call. */
    struct { unsigned char *data; size_t n; int active; } frag[256];
    unsigned allocated, pending, interleaved;
    /* Per-picture receive costs, independent of interleaved audio/control. */
    unsigned long long video_first, frag_first, tls_us, frag_tls_us;
    unsigned long long big_span, big_tls, big_push;
    unsigned long big_count, big_bytes;
    /* Bytes moved per VRX window: decrypted straight from rx, decrypted by
     * mbedtls_ssl_read (BIO copy + in-place + copy out), rx compaction,
     * TLS leftovers copied into tin. */
    unsigned long long mv_direct, mv_mbed, mv_rxmove, mv_tin, mv_compact_n;
    /* Video message assembled straight in the shared ring (av_native_reserve):
       msg base 10 bytes before the reservation, so msgid + u64 timestamp sit in
       the record header space and the Annex-B bytes start the record payload. */
    unsigned char *vring; size_t vring_cap;
    unsigned long input_count, input_max_us;
    int msg_ch, msg_flags, hd;
    const unsigned char *tin_view; /* borrowed only during synchronous ssl_read */
    unsigned char tin[65536]; size_t tin_r, tin_w;
    unsigned char tout[65536]; size_t tout_n;
    /* video */
    int vfd; unsigned long vbytes, vframes; int vsession;
    int cfd; unsigned long cbytes;   /* v26 CAP1 framed capture */
} aa_t;

static aa_t g_aa;
/* V61: encrypted frames of an older session seen before TLS (phone still in it) */
int g_aa_stale_frames;
/* V62: the last session broke (read/transport error after AUTH), not ended by the user or the
 * phone: the plugin connects again by itself (cicaa_lost). */
int g_aa_lost;
int cicaa_lost(void) { return g_aa_lost; }

static const char *ctlname(int id)
{
    switch (id) {
    case 1: return "VERSION_REQUEST"; case 2: return "VERSION_RESPONSE";
    case 3: return "SSL_HANDSHAKE"; case 4: return "AUTH_COMPLETE";
    case 5: return "SERVICE_DISCOVERY_REQUEST"; case 6: return "SERVICE_DISCOVERY_RESPONSE";
    case 7: return "CHANNEL_OPEN_REQUEST"; case 8: return "CHANNEL_OPEN_RESPONSE";
    case 0x0b: return "PING_REQUEST"; case 0x0c: return "PING_RESPONSE";
    case 0x0d: return "NAVIGATION_FOCUS_REQUEST"; case 0x0f: return "SHUTDOWN_REQUEST";
    case 0x11: return "VOICE_SESSION_REQUEST"; case 0x12: return "AUDIO_FOCUS_REQUEST";
    default: return "?";
    }
}

static void hexline(aa_t *a, const char *tag, const unsigned char *p, size_t n)
{
    char h[3 * 48 + 1];
    size_t i, m = n < 48 ? n : 48;
    for (i = 0; i < m; ++i) snprintf(h + 3 * i, 4, "%02x ", p[i]);
    h[3 * m] = 0;
    a->lg("%s len=%u: %s%s", tag, (unsigned)n, h, n > m ? "..." : "");
}

/* ---------------- protobuf wire helpers ---------------- */
#include "aa_proto.h"

/* ---------------- TLS BIO ---------------- */
static int bio_send(void *ctx, const unsigned char *b, size_t n)
{
    aa_t *a = (aa_t *)ctx;
    if (a->tout_n + n > sizeof a->tout) n = sizeof a->tout - a->tout_n;
    if (!n) return MBEDTLS_ERR_SSL_WANT_WRITE;
    memcpy(a->tout + a->tout_n, b, n);
    a->tout_n += n;
    return (int)n;
}
static int bio_recv(void *ctx, unsigned char *b, size_t n)
{
    aa_t *a = (aa_t *)ctx;
    size_t av = a->tin_w - a->tin_r;
    if (!av) return MBEDTLS_ERR_SSL_WANT_READ;
    if (n > av) n = av;
    memcpy(b, (a->tin_view ? a->tin_view : a->tin) + a->tin_r, n);
    a->tin_r += n;
    if (a->tin_r == a->tin_w) a->tin_r = a->tin_w = 0;
    return (int)n;
}
static void tin_push(aa_t *a, const unsigned char *p, size_t n)
{
    if (a->tin_r) {
        memmove(a->tin, a->tin + a->tin_r, a->tin_w - a->tin_r);
        a->mv_tin += a->tin_w - a->tin_r;
        a->tin_w -= a->tin_r; a->tin_r = 0;
    }
    if (a->tin_w + n > sizeof a->tin) n = sizeof a->tin - a->tin_w;
    memcpy(a->tin + a->tin_w, p, n);
    a->mv_tin += n;
    a->tin_w += n;
}

/* ---------------- frame I/O ---------------- */
static int put_frame(aa_t *a, int ch, int flags, const unsigned char *p, size_t n)
{
    unsigned char f[4 + 20000];
    if (n > 20000) return -1;
    f[0] = (unsigned char)ch; f[1] = (unsigned char)flags;
    f[2] = (unsigned char)(n >> 8); f[3] = (unsigned char)n;
    memcpy(f + 4, p, n);
    return a->t->send(a->t->ctx, f, (int)(4 + n)) == (int)(4 + n) ? 0 : -1;
}

/* send msgid+body; encrypted after AUTH (single frame, body <= 16 KB) */
static int send_msg(aa_t *a, int ch, int ctrl, int msgid, const unsigned char *body, size_t n)
{
    unsigned char m[16384 + 2];
    int flags = F_COMPLETE | (ctrl ? F_CONTROL : 0);
    if (n > 16384) return -1;
    m[0] = (unsigned char)(msgid >> 8); m[1] = (unsigned char)msgid;
    if (n) memcpy(m + 2, body, n);
    if (!a->enc) return put_frame(a, ch, flags, m, n + 2);
    {
        int w = mbedtls_ssl_write(a->ssl, m, n + 2);
        if (w != (int)(n + 2)) { a->lg("AA ssl_write %d", w); return -1; }
        w = put_frame(a, ch, flags | F_ENC, a->tout, a->tout_n);
        a->tout_n = 0;
        return w;
    }
}

static unsigned long long mono_us(void);
#include "aa_audio.h"

#define VRING_LEAD 10   /* msgid (2) + timestamp (8) of AV_MEDIA_TS */
/* Message base in the ring for a video message of at most max bytes, or NULL.
   The debug dumps need the original bytes, which in-place conversion rewrites. */
static unsigned char *vring_take(aa_t *a, size_t max)
{
    unsigned char *r;
    if (a->vfd >= 0 || a->cfd >= 0 || !(r = av_native_reserve(max))) return NULL;
    a->vring = r - VRING_LEAD;
    a->vring_cap = max + VRING_LEAD;
    return a->vring;
}
/* A message on another stream needs the ring (copy path) while a video message
   is still being assembled there: move what we have to owned storage first. */
static int vring_evict(aa_t *a, int ch)
{
    if (!a->vring) return 0;
    if (!a->frag[ch].data) {
        if (a->allocated >= 8 || !(a->frag[ch].data = malloc(RXCAP + 1))) return -1;
        a->allocated++;
    }
    memcpy(a->frag[ch].data, a->vring, a->frag[ch].n);
    a->vring = NULL;
    av_native_release();
    a->lg("AA video ring reservation moved to owned storage (%u bytes)", (unsigned)a->frag[ch].n);
    return 0;
}

static void rx_consume(aa_t *a, size_t k)
{
    a->rxr += k;
    a->rxn -= k;
    if (!a->rxn) a->rxr = 0;
}

/* 1 complete message, 0 timeout, <0 error. Short live polls can also
 * return 2 at a video fragment boundary to service input and ACKs. */
static int read_msg(aa_t *a, int timeout_ms)
{
    int waited = 0;
    /* Partial USB reads must not restart a short ACK/input poll. */
    unsigned long long deadline = timeout_ms > 0 && timeout_ms <= 5 ?
        mono_us() + 1000ULL * timeout_ms : 0;
    for (;;) {
        while (a->rxn >= 4) {
            const unsigned char *f = a->rx + a->rxr;
            int ch = f[0], fl = f[1];
            size_t sz = ((size_t)f[2] << 8) | f[3];
            size_t hdr = ((fl & F_COMPLETE) == F_FIRST) ? 8 : 4;
            int single = (fl & F_COMPLETE) == F_COMPLETE;
            size_t cap = single ? sizeof a->single - 1 : RXCAP;
            if (a->rxn < hdr + sz) break;
            if (ch == CH_VIDEO && single && a->frag[CH_VIDEO].active && a->vring && vring_evict(a, CH_VIDEO)) {
                a->lg("AA fragment storage exhausted ch=%d", ch);
                return -2;
            }
            if (fl & F_ENC) {
                if (!a->ssl) {
                    /* Connect again after Disconnect without re-plugging: the phone may
                       still send encrypted frames of the old session. Drop them instead of
                       failing the new session. */
                    rx_consume(a, hdr + sz);
                    a->lg("V60 skipped stale encrypted frame before TLS");
                    g_aa_stale_frames++;
                    continue;
                }
            }
            /* Preserve TLS record order, but never append PCM/control to an
               unfinished video message. Dispatch complete frames immediately. */
            if (a->pending > (unsigned)a->frag[ch].active) {
                if (++a->interleaved <= 4)
                    a->lg("AA interleave ch=%d flags=%02x video_pending=%u", ch, fl, (unsigned)a->frag[CH_VIDEO].n);
            }
            if (single) {
                a->msg = a->single;
                a->msgn = 0;
                if (ch == CH_VIDEO && !a->frag[CH_VIDEO].active && vring_take(a, sz))
                    { a->msg = a->vring; cap = a->vring_cap - 1; }
            } else {
                if ((fl & F_FIRST) && ch == CH_VIDEO) {
                    size_t total = ((size_t)f[4] << 24) | ((size_t)f[5] << 16) | ((size_t)f[6] << 8) | f[7];
                    a->vring = NULL;
                    if (total <= RXCAP) (void)vring_take(a, total + 16384);
                }
                if (ch == CH_VIDEO && a->vring) {
                    if (fl & F_FIRST) {
                        if (a->frag[ch].active) a->lg("AA restarted fragment ch=%d", ch);
                        else a->pending++;
                        a->frag[ch].active = 1;
                        a->frag[ch].n = 0;
                    }
                } else if (fl & F_FIRST) {
                    if (!a->frag[ch].data) {
                        if (a->allocated >= 8 || !(a->frag[ch].data = malloc(RXCAP + 1))) {
                            a->lg("AA fragment storage exhausted ch=%d", ch);
                            return -2;
                        }
                        a->allocated++;
                    }
                    if (a->frag[ch].active) a->lg("AA restarted fragment ch=%d", ch);
                    else a->pending++;
                    a->frag[ch].active = 1;
                    a->frag[ch].n = 0;
                } else if (!a->frag[ch].active) {
                    a->lg("AA orphan fragment ch=%d flags=%02x", ch, fl);
                    return -2;
                }
                if (ch == CH_VIDEO && a->vring) { a->msg = a->vring; cap = a->vring_cap - 1; }
                else a->msg = a->frag[ch].data;
                a->msgn = a->frag[ch].n;
            }
            if (ch == CH_VIDEO && (fl & F_FIRST)) {
                if (single) { a->video_first = mono_us(); a->tls_us = 0; }
                else { a->frag_first = mono_us(); a->frag_tls_us = 0; }
            }
            if (fl & F_ENC) {
                unsigned long long t0 = ch == CH_VIDEO ? mono_us() : 0;
                const unsigned char *pl = f + hdr;
                size_t left = sz;
                if (!a->tin_w) {
                    /* Whole GCM records: decrypt straight from rx into the message. */
                    size_t outn, used;
                    int d = aa_tls_rx_direct(a->ssl, pl, left, a->msg + a->msgn, cap + 1 - a->msgn, &outn, &used);
                    a->msgn += outn;
                    a->mv_direct += outn;
                    if (d == AA_TLS_RX_OVERFLOW || a->msgn > cap) { a->lg("AA rx overflow ch=%d", ch); return -2; }
                    if (d < 0) { a->lg("AA decrypt direct: bad record MAC ch=%d", ch); return -4; }
                    pl += used;
                    left -= used;
                }
                if (left) {
                    size_t before = a->msgn;
                    /* Let the TLS BIO read directly from the assembled USB frame.
                       The handshake and any leftover bytes still use owned storage. */
                    if (!a->tin_w) {
                        a->tin_view = pl;
                        a->tin_w = left;
                    } else tin_push(a, pl, left);
                    for (;;) {
                        int r = mbedtls_ssl_read(a->ssl, a->msg + a->msgn, cap + 1 - a->msgn);
                        if (r > 0) {
                            a->msgn += (size_t)r;
                            if (a->msgn > cap) { a->tin_view = NULL; a->lg("AA rx overflow ch=%d", ch); return -2; }
                            continue;
                        }
                        if (r == MBEDTLS_ERR_SSL_WANT_READ) {
                            if (a->tin_view && a->tin_w > a->tin_r) {
                                memcpy(a->tin + a->tin_r, a->tin_view + a->tin_r, a->tin_w - a->tin_r);
                                a->mv_tin += a->tin_w - a->tin_r;
                            }
                            a->tin_view = NULL;
                            break;
                        }
                        a->tin_view = NULL;
                        { char e[96]; mbedtls_strerror(r, e, sizeof e); a->lg("AA decrypt -0x%04x %s", -r, e); }
                        return -4;
                    }
                    a->mv_mbed += a->msgn - before;
                }
                if (ch == CH_VIDEO) {
                    if (single) a->tls_us = mono_us() - t0;
                    else a->frag_tls_us += mono_us() - t0;
                }
            } else {
                if (a->msgn + sz > cap) { a->lg("AA rx overflow"); return -2; }
                memcpy(a->msg + a->msgn, f + hdr, sz);
                a->msgn += sz;
            }
            rx_consume(a, hdr + sz);
            a->msg_ch = ch; a->msg_flags = fl;
            if (single) {
                if (ch == CH_VIDEO && a->msg == a->vring) a->vring = NULL;
                return 1;
            }
            if (fl & F_LAST) {
                if (ch == CH_VIDEO) {
                    a->video_first = a->frag_first;
                    a->tls_us = a->frag_tls_us;
                }
                a->frag[ch].active = 0;
                a->frag[ch].n = 0;
                a->pending--;
                if (ch == CH_VIDEO) a->vring = NULL;   /* av_push publishes or releases it */
                return 1;
            }
            a->frag[ch].n = a->msgn;
            if (deadline && ch == CH_VIDEO) return 2;
        }
        if (waited >= timeout_ms) return 0;
        {
            /* in slices of at most 100 ms, and never longer than the caller asked for */
            int slice = timeout_ms - waited < 100 ? timeout_ms - waited : 100;
            int r;
            if (deadline) {
                unsigned long long now = mono_us();
                if (now >= deadline) return 0;
                slice = ((unsigned)(deadline - now) + 999u) / 1000u;
            }
            if (a->rxr && RXCAP - a->rxr - a->rxn < RX_COMPACT_AT) {
                memmove(a->rx, a->rx + a->rxr, a->rxn);
                a->mv_rxmove += a->rxn;
                a->mv_compact_n++;
                a->rxr = 0;
            }
            r = a->t->recv(a->t->ctx, a->rx + a->rxr + a->rxn, (int)(RXCAP - a->rxr - a->rxn), slice);
            if (r < 0) { a->lg("AA transport recv error %d", r); return -1; }
            if (r == 0) {
                if (deadline) return 0;
                waited += slice;
            } else a->rxn += (size_t)r;
        }
    }
}

static int verify_any(void *p, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    aa_t *a = (aa_t *)p;
    char subj[128];
    mbedtls_x509_dn_gets(subj, sizeof subj, &crt->subject);
    a->lg("AA phone cert depth=%d flags=0x%x subject=%s", depth, (unsigned)*flags, subj);
    *flags = 0;
    return 0;
}

extern int cicaa_entropy(void *d, unsigned char *o, size_t n, size_t *olen);

/* ---------------- service discovery response ---------------- */
/* ---- v49: input + projection control from the plugin (any thread) ----
 * Only the AA session thread writes to TLS: plugin calls enqueue, the main
 * loop drains every <=100 ms. kind 1 = key (value 1 down / 0 up),
 * kind 2 = relative (rotary, value = signed steps). */
#include <pthread.h>
static pthread_mutex_t g_inmu = PTHREAD_MUTEX_INITIALIZER;
static struct { int kind, code, val; unsigned long long queued; } g_inq[32];
static unsigned g_inw, g_inr;
static volatile int g_proj = 1;        /* 1 projected (AA on screen), 0 native */
static volatile int g_proj_req;        /* 1 = plugin asks projection back */
static volatile int g_night_last = 0;  /* latest 0 day / 1 night from plugin (car RLS or fixed) */
int g_aa_usb_err = 0;                  /* 1 = active session dropped on USB bulk-IN transport error */
int cicaa_input(int kind, int code, int value)
{
    int ok = 0;
    if (kind == CICAA_IN_NIGHT) g_night_last = code ? 1 : 0;
    pthread_mutex_lock(&g_inmu);
    if (g_inw - g_inr < 32) { unsigned i = g_inw++ % 32; g_inq[i].kind = kind; g_inq[i].code = code; g_inq[i].val = value; g_inq[i].queued = mono_us(); ok = 1; }
    pthread_mutex_unlock(&g_inmu);
#ifndef CICAA_HOST_TEST
    if (ok && (kind == CICAA_IN_KEY || kind == CICAA_IN_REL)) aa_usb_wake_input();
#endif
    return ok ? 0 : -1;
}
int cicaa_projection(void) { return g_proj; }
void cicaa_project(void) { g_proj_req = 1; }
/* ---- MediaPlaybackStatusService ("Now Playing" metadata, channel 8) ---- */
static pthread_mutex_t g_media_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_media_song[64], g_media_artist[48], g_media_line[120];
static int g_media_state = 0;   /* raw playback state from 0x8001 (logged only) */
static void media_meta_reset(void)
{
    pthread_mutex_lock(&g_media_mu);
    g_media_song[0] = g_media_artist[0] = g_media_line[0] = 0;
    g_media_state = 0;
    pthread_mutex_unlock(&g_media_mu);
}
static void media_meta_rebuild_locked(void)
{
    aa_media_meta_format(g_media_artist, g_media_song, g_media_state, g_media_line, sizeof g_media_line);
}
int cicaa_media(char *out, unsigned cap)
{
    unsigned len = 0;
    if (!out || !cap) return 0;
    out[0] = 0;
    pthread_mutex_lock(&g_media_mu);
    if (g_media_line[0]) {
        snprintf(out, cap, "%s", g_media_line);
        len = (unsigned)strlen(out);
    }
    pthread_mutex_unlock(&g_media_mu);
    return (int)len;
}
static int media_status_dispatch(aa_t *a, int id, const unsigned char *b, size_t n)
{
    if (id == MEDIA_PLAYBACK_STATUS) {
        unsigned long long st_v = 0; int has = 0;
        if (!pb_uint64(b, n, 1, &st_v, &has) && has && st_v <= 3ULL) {
            pthread_mutex_lock(&g_media_mu);
            g_media_state = (int)st_v;
            media_meta_rebuild_locked();
            pthread_mutex_unlock(&g_media_mu);
            a->lg("AA media status state=%u", (unsigned)st_v);
        }
        return 0;
    }
    if (id == MEDIA_PLAYBACK_META) {
        char song[64], artist[48];
        int has_s = 0, has_a = 0;
        if (pb_string(b, n, 1, song, sizeof song, &has_s)) has_s = 0;
        if (pb_string(b, n, 2, artist, sizeof artist, &has_a)) has_a = 0;
        pthread_mutex_lock(&g_media_mu);
        if (has_s) snprintf(g_media_song, sizeof g_media_song, "%s", song);
        else g_media_song[0] = 0;
        if (has_a) snprintf(g_media_artist, sizeof g_media_artist, "%s", artist);
        else g_media_artist[0] = 0;
        if (!g_media_state) g_media_state = 2;
        media_meta_rebuild_locked();
        a->lg("AA media metadata: %s", g_media_line[0] ? g_media_line : "(empty)");
        pthread_mutex_unlock(&g_media_mu);
        return 0;
    }
    return 0;
}
/* Microphone / AA voice (aa_mic.h). The plugin calls cicaa_mic_hold(1) when the AA picture
 * is shown and (0) when it is gone, and polls cicaa_speech_want(): 1 = audio connection 0x31
 * (car microphone + speech output) is needed now; it requests/releases 0x31 on the HMI thread. */
void cicaa_mic_hold(int on) { mic_hold(on); }
int cicaa_speech_want(void) { return g_speech_want; }
/* Plugin (HMI thread): 1 once connection 0x58 is granted, 0 right before it is released.
 * The first call switches the gate on: from then on FABNavi is written only while 1. */
/* Plugin (HMI thread): 1 while the microphone connection (0x2E) is granted, 0 when it goes. */
void cicaa_mic_connection(int on)
{
    g_mic_gate = 1; g_mic_conn = on != 0;
}
void cicaa_voice_connection(int on)
{
#ifndef CICAA_HOST_TEST
    g_voice_gate = 1;
    if (on > 0) { g_voice_drop = 0; if (!g_voice_conn) g_voice_conn_ms = mic_ms(); g_voice_conn = 1; }
    else { g_voice_conn = 0; g_voice_drop = on < 0; }
    if (g_mic_lg) g_mic_lg("voice: connection 0x58 %s", on > 0 ? "granted" : on < 0 ? "unavailable (discard)" : "released");
#else
    (void)on;
#endif
}
static unsigned long long mono_us(void)
{
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long long)t.tv_sec * 1000000ULL + (unsigned long long)t.tv_nsec / 1000ULL;
}
static void input_events(aa_t *a);
static void input_drain(aa_t *a);
/* Optional settings (AAP_VIDEO_TXT, AAP_DRIVER_TXT), read at every connection. */
static int read_small(const char *path, char *b, int size)
{
    int n, fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    n = read(fd, b, size - 1); close(fd);
    if (n < 0) n = 0;
    b[n] = 0; return n;
}
/* video.txt: "margin_w margin_h [dpi]". The phone draws its UI in
 * (800 - margin_w) x (480 - margin_h); a different shape needs a matching geom.txt.
 * Example for a full 1280x480 screen with the right proportions on a CIC whose video
 * scaler only takes ~600 px wide sources (E60): video.txt "200 256 96" and
 * geom.txt "100 128 600 224 0 0 1280 480".
 * Margins above 600 x 320 (UI smaller than 200 x 160) or dpi outside 60..400 are
 * ignored and the defaults kept. Returns 1 when video.txt set the margins. */
static int g_video_topleft;
static int video_cfg(unsigned *mw, unsigned *mh, unsigned *dpi)
{
    char b[64]; unsigned v[3]; int k = 0; const char *p = b;
    *mw = AAP_MARGIN_W; *mh = AAP_MARGIN_H; *dpi = AAP_DPI; g_video_topleft = 1;
    if (!read_small(AAP_VIDEO_TXT, b, sizeof b)) return 0;
    /* optional 4th word "topleft": keep the UI area in the top-left corner (ui_config) as
       with the built-in margins. The DSP shows only the left 720 columns of the 800x480
       stream, so a centred area can be at most ~600 px wide, a top-left one 720 px:
       "80 210 116 topleft" + geom.txt "0 0 720 270 0 0 1280 480" = full screen, 8:3. */
    g_video_topleft = strstr(b, "top") != 0;
    while (*p && k < 3) {
        while (*p && (*p < '0' || *p > '9')) ++p;
        if (!*p) break;
        v[k] = 0;
        while (*p >= '0' && *p <= '9') { if (v[k] < 100000) v[k] = v[k] * 10 + (unsigned)(*p - '0'); ++p; }
        ++k;
    }
    if (k >= 3 && v[2] >= 60 && v[2] <= 400) *dpi = v[2];
    if (k >= 2 && v[0] <= 600 && v[1] <= 320) { *mw = v[0]; *mh = v[1]; return 1; }
    return 0;
}
/* gps.txt: "off" = do not announce LOCATION and do not forward the CIC position
 * (the phone then uses its own GPS). Read at each connection. */
static int g_gps_off;
static int gps_off(void)
{
    char b[16]; const char *p = b;
    if (!read_small(AAP_GPS_TXT, b, sizeof b)) return 0;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    return (p[0] == 'o' || p[0] == 'O') && (p[1] == 'f' || p[1] == 'F');
}
/* driver.txt: "right" for right-hand drive, "left" for left-hand drive;
 * rhd.on flag file enables right-hand drive without a text file (UK/JDM/AU). */
static int driver_right(void)
{
    char b[16]; const char *p = b;
    if (read_small(AAP_DRIVER_TXT, b, sizeof b)) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p) return *p == 'r' || *p == 'R';
    }
    return access(AAP_RHD_ON, F_OK) == 0;
}
/* daynight.txt / carnight.on: -1 = AA automatic (default, NIGHT_DATA not announced -> phone sunset),
 * 0 = Always day, 1 = Always night, 2 = Car automatic (BMW RLS / xenon headlights via CICAA_IN_NIGHT). */
static int g_night_on = 0;
static int g_daynight = -1;
static int daynight_cfg(void)
{
    char b[24]; const char *p = b;
    if (read_small(AAP_DAYNIGHT_TXT, b, sizeof b)) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p == 's' || *p == 'S') return -1; /* handled by solar night_begin() */
        if (*p == 'c' || *p == 'C') return 2;
        if (*p == 'n' || *p == 'N' || *p == '1') return 1;
        if (*p == 'd' || *p == 'D' || *p == '0') {
            if ((p[0] == 'd' || p[0] == 'D') && (p[1] == 'a' || p[1] == 'A') && (p[2] == 'r' || p[2] == 'R')) return 1; /* "dark" */
            if ((p[0] == 'd' || p[0] == 'D') && (p[1] == 'e' || p[1] == 'E')) return -1; /* "default" */
            return 0;
        }
        if (*p == 'l' || *p == 'L') return 0; /* "light" */
        if (*p == 'a' || *p == 'A') return -1; /* "auto" / "aa" */
    }
    if (access(AAP_CARNIGHT_ON, F_OK) == 0) return 2;
    return -1;
}
static int vack_maxfps(void);
/* daynight.txt "sun": NIGHT_DATA(10) = day or night from the sun (aa_night.h), for Android Auto's "automatic"
 * theme. Announced only with that file and with the CIC's clock set at the connection; otherwise the phone keeps
 * deciding. Read at each connection. */
#define NIGHT_CHECK_US 10000000ULL
static struct { int on, val, tz, dst, have_pos; double lat, lon; unsigned long long next; } g_night;
static int night_clock(long *utc)
{
    time_t now = time(0); struct tm tm;
    if (!localtime_r(&now, &tm) || tm.tm_year + 1900 < 2025 || tm.tm_year + 1900 > 2060) return 0;
    *utc = night_utc(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, g_night.tz, g_night.dst);
    return 1;
}
/* 1 = the state changed. Until the first position: 50 north, in the middle of the time zone. */
static int night_update(void)
{
    long utc; int v;
    double lat = g_night.have_pos ? g_night.lat : 50.0, lon = g_night.have_pos ? g_night.lon : g_night.tz / 4.0;
    if (!night_clock(&utc)) return 0;
    v = night_from_sun(night_sun(utc, lat, lon), g_night.val);
    if (v == g_night.val) return 0;
    g_night.val = v;
    return 1;
}
static void night_begin(aa_t *a)
{
    char b[24], *p = b; long utc; int m;
    g_night.on = 0; g_night.val = -1; g_night.tz = 60; g_night.dst = 1;    /* the position stays known */
    if (!read_small(AAP_DAYNIGHT_TXT, b, sizeof b)) return;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if ((p[0] | 32) != 's' || (p[1] | 32) != 'u' || (p[2] | 32) != 'n') return;
    p += 3;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p == '-' || (*p >= '0' && *p <= '9')) {
        m = atoi(p);
        if (m >= -720 && m <= 840) g_night.tz = m;
    }
    if (strchr(p, 'f') || strchr(p, 'F')) g_night.dst = 0;
    if (!night_clock(&utc)) { a->lg("DAYNIGHT not sent: the CIC's clock is not set"); return; }
    night_update(); g_night.on = 1; g_night.next = mono_us() + NIGHT_CHECK_US;
    a->lg("DAYNIGHT sun: %s at the start, UTC %02ld:%02ld (clock %d min ahead in winter%s)", g_night.val ? "night" : "day",
          utc / 3600 % 24, utc / 60 % 60, g_night.tz, g_night.dst ? ", EU/UK summer time" : "");
}
static void night_send(aa_t *a)
{
    pb_t ev, s;
    memset(&ev, 0, sizeof ev); memset(&s, 0, sizeof s);
    pb_u(&s, 1, g_night.val == 1);     /* NightModeData{1 is_night} */
    pb_msg(&ev, 10, &s);
    send_msg(a, CH_SENSOR, 0, SENSOR_EVENT, ev.b, ev.n);
    a->lg("DAYNIGHT -> phone: %s (%s)", g_night.val == 1 ? "night" : "day", g_night.have_pos ? "sun at the CIC's position" : "no position yet");
}
/* From the main loop: at most one look every 10 s, one message per change. */
static void night_tick(aa_t *a)
{
    if (!g_night.on || !a->vframes || mono_us() < g_night.next) return;
    g_night.next = mono_us() + NIGHT_CHECK_US;
    if (night_update()) night_send(a);
}
static int send_sd_response(aa_t *a)
{
    pb_t sd, ch, sub, cfg, item;
    unsigned mw, mh, dpi; int vfile, rhd = driver_right(), dn, maxfps = vack_maxfps(), fps60, split;
    g_gps_off = gps_off();
    night_begin(a);
    dn = daynight_cfg();
    split = access(AAP_SPLIT_ON, F_OK) == 0;
    g_night_on = !g_night.on && dn >= 0;
    g_daynight = dn == 2 ? g_night_last : dn;
    memset(&sd, 0, sizeof sd);
    /* channel 2: sensor DRIVING_STATUS(13). NIGHT_DATA(10) is announced when daynight.txt
       or carnight.on selects sun, day, night, or car automatic; otherwise the phone uses sunset. */
    memset(&ch, 0, sizeof ch); memset(&sub, 0, sizeof sub);
    memset(&item, 0, sizeof item); pb_u(&item, 1, 13); pb_msg(&sub, 1, &item);
    if (g_night_on) { memset(&item, 0, sizeof item); pb_u(&item, 1, 10); pb_msg(&sub, 1, &item); }
    if (g_night.on) { memset(&item, 0, sizeof item); pb_u(&item, 1, 10); pb_msg(&sub, 1, &item); }
    /* LOCATION(1): the CIC's own position (dead reckoning with wheel/gyro sensors, so it
       stays good in tunnels, car parks and street canyons) is forwarded from the plugin,
       see input_drain(). The phone uses it for navigation instead of its own GPS. */
    if (!g_gps_off) { memset(&item, 0, sizeof item); pb_u(&item, 1, 1); pb_msg(&sub, 1, &item); }
    pb_u(&ch, 1, CH_SENSOR); pb_msg(&ch, 2, &sub); pb_msg(&sd, 1, &ch);
    /* channel 3: video H.264 800x480, 30 fps (v19). Default: UI area 720x360 in the
       top-left corner (see aap_paths.h). video.txt overrides margins/dpi; then the UI is
       centred by the phone (no ui_config) and geom.txt must match. */
    vfile = video_cfg(&mw, &mh, &dpi);
#ifdef AA_HD
    a->hd = access(AAP_HD_ON, F_OK) == 0 && access(AAP_SD_ONLY, F_OK) != 0;
    if (a->hd && split) {
        mw = 480; mh = 240; dpi = 160; vfile = g_video_topleft = 1;
        a->lg("AA HD 1280x720/30 Split-Screen UI 800x480 top-left 160dpi");
    } else if (a->hd) {
        mw = 0; mh = 240; dpi = 180; vfile = g_video_topleft = 1;
        a->lg("AA HD 1280x720/30 UI 1280x480 top 180dpi");
    }
#endif
    if (!a->hd && split && !vfile) {
        mw = 0; mh = 0; dpi = 140; vfile = g_video_topleft = 1;
        a->lg("AA SD 800x480 Split-Screen UI 800x480 top-left 140dpi");
    }
    fps60 = !a->hd && (maxfps == 0 || maxfps > 30);
    memset(&ch, 0, sizeof ch); memset(&sub, 0, sizeof sub); memset(&cfg, 0, sizeof cfg);
    /* v19: field 2 frame_rate 2 = 30 fps (1 = 60 fps when maxfps.txt requests >30 or 0 on SD). */
    pb_u(&cfg, 1, a->hd ? 2 : 1); pb_u(&cfg, 2, fps60 ? 1 : 2); pb_u(&cfg, 3, mw); pb_u(&cfg, 4, mh); pb_u(&cfg, 5, dpi);
    /* VideoConfiguration field 11 ui_config { 1 margins { 2 bottom, 4 right } }: AA puts
       its UI area in the top-left corner instead of centring it. */
    if (!vfile || g_video_topleft) {
        pb_t ins, ui; memset(&ins, 0, sizeof ins); memset(&ui, 0, sizeof ui);
        pb_u(&ins, 2, vfile ? mh : AAP_UI_MARGIN_BOTTOM); pb_u(&ins, 4, vfile ? mw : AAP_UI_MARGIN_RIGHT);
        pb_msg(&ui, 1, &ins); pb_msg(&cfg, 11, &ui);
    }
    pb_u(&sub, 1, 3 /* VIDEO */); pb_msg(&sub, 4, &cfg); pb_u(&sub, 5, 1);
    pb_u(&ch, 1, CH_VIDEO); pb_msg(&ch, 3, &sub); pb_msg(&sd, 1, &ch);
    /* channel 1: input - rotary/DPAD keycodes, touch 800x480 */
    memset(&ch, 0, sizeof ch); memset(&sub, 0, sizeof sub); memset(&cfg, 0, sizeof cfg);
    {   static const unsigned kc[] = {3, 4, 5, 19, 20, 21, 22, 23, 65536, 65537, 65538, 84, 85, 87, 88, 126, 127};
        unsigned i; for (i = 0; i < sizeof kc / sizeof kc[0]; ++i) pb_u(&sub, 1, kc[i]); }
    /* v57b: no touchscreen_config -> AA uses rotary (non-touch) UI. */
    pb_u(&ch, 1, CH_INPUT); pb_msg(&ch, 4, &sub); pb_msg(&sd, 1, &ch);
    audio_discovery(&sd);
    /* channel 8: MediaPlaybackStatusService (Service field 9, empty message) for Now Playing metadata */
    memset(&ch, 0, sizeof ch); memset(&sub, 0, sizeof sub);
    pb_u(&ch, 1, CH_MEDIA_STATUS); pb_msg(&ch, 9, &sub); pb_msg(&sd, 1, &ch);
    pb_str(&sd, 2, "CIC");            /* head_unit_name */
    pb_str(&sd, 3, "BMW CIC");        /* car_model */
    pb_str(&sd, 4, "2010");           /* car_year */
    pb_str(&sd, 5, "0000000001");     /* car_serial */
    /* driver_position (current AA protocol): 0 = left, 1 = right. Phones read the old
     * value 1 ("left_hand_drive = true") as RIGHT and put the rail on the wrong side. */
    pb_u(&sd, 6, rhd ? 1 : 0);
    pb_str(&sd, 7, "CIC lab");        /* headunit_manufacturer */
    pb_str(&sd, 8, "CIC HIGH");       /* headunit_model */
    pb_str(&sd, 9, "1");              /* sw_build */
    pb_str(&sd, 10, "1.0");           /* sw_version */
    pb_u(&sd, 11, 0);
    pb_u(&sd, 12, 0);
    if (send_msg(a, CH_CONTROL, 0, M_SD_RESP, sd.b, sd.n)) {
        a->lg("AA SERVICE_DISCOVERY_RESPONSE send failed");return -1;
    }
    a->lg("AA tx SERVICE_DISCOVERY_RESPONSE %u bytes (input/sensor/video + %s%sspeech/system + mic descriptor; capture unavailable)", (unsigned)sd.n, g_usb_media ? (g_aac ? "AAC-LC media(v56)/" : "PCM media/") : "", "PCM ");
    a->lg("AA video margins %u x %u (UI %u x %u), dpi %u, %dfps (maxfps=%d), driver %s, %s", mw, mh, (a->hd ? 1280u : 800u) - mw, (a->hd ? 720u : 480u) - mh, dpi, fps60 ? 60 : 30, maxfps, rhd ? "right" : "left", a->hd ? "HD (top-left)" : vfile ? (g_video_topleft ? "video.txt (top-left)" : "video.txt (centred)") : "built-in (top-left)");
    a->lg("V17 BT1 media %s", g_usb_media ? "over USB ch4 -> DSP (default v54)" : "NOT announced (BT Audio mode): phone uses Bluetooth A2DP");
    return 0;
}

static void send_sensor_events(aa_t *a)
{
    pb_t ev, s;
    memset(&ev, 0, sizeof ev); memset(&s, 0, sizeof s);
    pb_u(&s, 1, 0);                    /* driving status UNRESTRICTED (parked) */
    pb_msg(&ev, 13, &s);
    if (g_night_on) {
        memset(&s, 0, sizeof s);
        pb_u(&s, 1, g_daynight ? 1 : 0);
        pb_msg(&ev, 10, &s);
    }
    send_msg(a, CH_SENSOR, 0, SENSOR_EVENT, ev.b, ev.n);
    a->lg("AA tx sensor event (driving=parked daynight=%s)", g_night.on ? "sun" : !g_night_on ? "auto" : g_daynight ? "night" : "day");
    if (g_night.on) night_send(a);
}

#include "aa_vack.h"

/* v47: force a fresh IDR by toggling video focus native(2) -> projected(1). */
static void video_idr_request(aa_t *a, const char *why)
{
    pb_t f; memset(&f, 0, sizeof f); pb_u(&f, 1, 2); pb_u(&f, 2, 0);
    send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, f.b, f.n);
    memset(&f, 0, sizeof f); pb_u(&f, 1, 1); pb_u(&f, 2, 0);
    send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, f.b, f.n);
    a->lg("V47 IDR request: video focus toggled for %s", why);
}
static unsigned g_vdrop_row, g_vdrop_total;   /* video messages dropped in a row / per process */

static int on_video(aa_t *a, int id, const unsigned char *p, size_t n)
{
    size_t off = (id == AV_MEDIA_TS) ? 8 : 0;   /* u64 timestamp first */
    unsigned long long t0 = 0;
    if (n >= 16384u) {
        input_events(a); /* final fragment decrypted, before the NAL scan */
        t0 = mono_us();
    }
    int rc = n < off ? -1 : av_push(id, p, n);
    if (!rc && t0 && a->video_first && t0 >= a->video_first) {
        a->big_push += mono_us() - t0;
        a->big_span += t0 - a->video_first;
        a->big_tls += a->tls_us;
        a->big_bytes += n;
        if (++a->big_count == 20) {
            a->lg("VRX >=16KiB n=20 avg_bytes=%lu first_frag_to_dispatch_us=%lu tls_us=%lu push_us=%lu tls_ns_per_byte=%lu",
                  a->big_bytes/20, (unsigned long)(a->big_span/20),
                  (unsigned long)(a->big_tls/20), (unsigned long)(a->big_push/20),
                  a->big_bytes ? (unsigned long)(a->big_tls * 1000ULL / a->big_bytes) : 0UL);
            /* All channels since the previous line, in KiB. */
            a->lg("VMOVE KiB direct=%lu mbedtls=%lu rx_compact=%lu (%lu times) tin=%lu ring_inplace=%lu ring_copy=%lu ring_staged=%lu",
                  (unsigned long)(a->mv_direct >> 10), (unsigned long)(a->mv_mbed >> 10),
                  (unsigned long)(a->mv_rxmove >> 10), (unsigned long)a->mv_compact_n,
                  (unsigned long)(a->mv_tin >> 10), (unsigned long)(av_mv_inplace >> 10),
                  (unsigned long)(av_mv_copied >> 10), (unsigned long)(av_mv_staged >> 10));
            av_mv_inplace = av_mv_copied = av_mv_staged = 0;
            a->big_count = a->big_bytes = 0;
            a->big_push = a->big_span = a->big_tls = 0;
            a->mv_direct = a->mv_mbed = a->mv_rxmove = a->mv_compact_n = a->mv_tin = 0;
        }
    }
    if (rc == -2 || rc == -3) {
        /* Car 2026-12-16: one rejected 1.7 KB picture ended the whole session. Drop the
           message instead, ACK it (the phone sends nothing more without the credit) and,
           when the decoder lost a picture, ask the phone for an IDR. Only many rejects in
           a row end the session. */
        unsigned in_row = ++g_vdrop_row, total = ++g_vdrop_total;
        if (in_row <= 3 || total % 50 == 0)
            a->lg("V13 video dropped (%s) id=%d bytes=%u, %u in a row, %u total",
                  av_reject_reason(), id, (unsigned)n, in_row, total);
        if (in_row <= 3 && n > off) hexline(a, "V13 dropped", p + off, n - off);
        if (in_row >= 90) {
            a->lg("V13 VIDEO_REJECTED %u in a row (%s); giving up", in_row, av_reject_reason());
            return -1;
        }
        if (rc == -2 && g_proj && (in_row == 1 || in_row % 15 == 0)) video_idr_request(a, "dropped picture");
        if (vack_send(a)) return -1;
        return 0;
    }
    if (rc) {
        a->lg("V13 VIDEO_REJECTED id=%d bytes=%u (%s); no ACK", id, (unsigned)n, av_reject_reason());
        return -1;
    }
    g_vdrop_row = 0;
    if (a->vfd >= 0 && a->vbytes < 16UL * 1024 * 1024) {
        write(a->vfd, p + off, n - off);
        a->vbytes += n - off;
    }
    /* v26 CAP1: one record per AA message, keeps boundaries + timestamp.
       record = 'V' id(1) ts(8, raw BE, 0 if none) len(4 BE) payload */
    if (a->cfd >= 0 && a->cbytes < 32UL * 1024 * 1024) {
        unsigned char h[14]; size_t len = n - off;
        memset(h, 0, sizeof h);
        h[0] = 'V'; h[1] = (unsigned char)id;
        if (off) memcpy(h + 2, p, 8);
        h[10] = (unsigned char)(len >> 24); h[11] = (unsigned char)(len >> 16);
        h[12] = (unsigned char)(len >> 8);  h[13] = (unsigned char)len;
        if (write(a->cfd, h, sizeof h) == (int)sizeof h && write(a->cfd, p + off, len) == (int)len)
            a->cbytes += sizeof h + len;
        else { close(a->cfd); a->cfd = -1; }
    }
    if (a->vframes < 3) hexline(a, "AA video", p + off, n - off);
    ++a->vframes;
    if (a->vframes % 30 == 1)
        a->lg("AA video frames=%lu bytes=%lu", a->vframes, a->vbytes);
    /* Pacing (car 2026-12-13): the DSP decodes ~19-25 pictures/s, the phone sends 30. With
       max_unacked 1 the phone sends the next picture only after our ACK, and its encoder
       drops what it cannot send. So the ACK waits while the DSP has VACK_MAX or more
       pictures queued (no queue, no lag), at most VACK_HOLD_US (the phone must not time out). */
    if (vack_on_frame(a)) return -1;
    /* v47 LIVE1: reader (cicaalive) attached late -> force a fresh IDR by
       toggling video focus native(2) -> projected(1). */
    if (av_native_want_idr()) video_idr_request(a, "late reader");
    return 0;
}

/* dispatch one decrypted message; returns 1 to stop */
/* v49: send queued iDrive input as InputEventIndication (msg 0x8001, ch 1):
 * {1 timestamp_us, 4 KeyEvent{1 Key{1 keycode, 2 down, 3 meta, 4 longpress}},
 *  6 RelativeEvent{1 Rel{1 keycode, 2 delta}}}. Also projection re-request. */
static void input_events(aa_t *a)
{
    for (;;) {
        int kind, code, val; pb_t ev, outer, item; unsigned long long ts, queued;
        pthread_mutex_lock(&g_inmu);
        if (g_inr == g_inw) { pthread_mutex_unlock(&g_inmu); break; }
        { unsigned i = g_inr++ % 32; kind = g_inq[i].kind; code = g_inq[i].code; val = g_inq[i].val; queued = g_inq[i].queued; }
        pthread_mutex_unlock(&g_inmu);
        if (kind == CICAA_IN_BYEBYE) {
            /* Disconnect button: ByeByeRequest{1 reason = 1 USER_SELECTION} on the control
               channel. The phone closes AA cleanly and answers SHUTDOWN_RESPONSE (0x10),
               which ends the session (dispatch). Before, AA kept running on the phone
               after the CIC side stopped. */
            memset(&ev, 0, sizeof ev); pb_u(&ev, 1, 1);
            send_msg(a, CH_CONTROL, 0, M_SHUTDOWN_REQ, ev.b, ev.n);
            a->lg("V58 disconnect: SHUTDOWN_REQUEST sent");
            continue;
        }
        if (kind == CICAA_IN_NIGHT) {
            int v = code ? 1 : 0;
            g_night_last = v;
            if (!g_night_on || v == g_daynight) continue;
            g_daynight = v;
            if (a->vframes) {
                memset(&ev, 0, sizeof ev); memset(&item, 0, sizeof item);
                pb_u(&item, 1, g_daynight ? 1 : 0);
                pb_msg(&ev, 10, &item);
                send_msg(a, CH_SENSOR, 0, SENSOR_EVENT, ev.b, ev.n);
                a->lg("AA night mode -> %s", g_daynight ? "night" : "day");
            }
            continue;
        }
        if (kind == CICAA_IN_LOCATION) {
            /* V61: CIC position from the plugin (RHMI data model vehicle.location, text
               "lat,lon" in CIC units: 2^32 = 360 degrees) -> SensorEvent{1 LocationData{
               1 timestamp, 2 latitude_e7, 3 longitude_e7, 4 accuracy_e3}} on the sensor
               channel. e7 = raw * 360e7 / 2^32 = (raw * 1.8e9) >> 31. Accuracy is reported
               as 10 m. Only sent once video runs (the session is fully up). The plugin
               delivers about one position per second. Car test: AA navigation followed the
               car smoothly, also in tunnels and an underground car park. */
            static unsigned gps_sent;
            int lat_e7 = (int)(((long long)code * 1800000000LL) >> 31);
            int lon_e7 = (int)(((long long)val * 1800000000LL) >> 31);
            if (code || val) {         /* for daynight.txt "sun"; stays in the CIC, also with gps.txt "off" */
                if (!g_night.have_pos) g_night.next = 0;
                g_night.have_pos = 1; g_night.lat = lat_e7 / 1e7; g_night.lon = lon_e7 / 1e7;
            }
            if (!a->vframes || g_gps_off) continue;
            memset(&ev, 0, sizeof ev); memset(&item, 0, sizeof item);
            ts = mono_us();
            pb_u(&item, 1, (unsigned long)(ts & 0xffffffffUL));
            pb_s32(&item, 2, lat_e7); pb_s32(&item, 3, lon_e7); pb_u(&item, 4, 10000);
            pb_msg(&ev, 1, &item);
            send_msg(a, CH_SENSOR, 0, SENSOR_EVENT, ev.b, ev.n);
            if (++gps_sent == 1 || !(gps_sent & 63))
                a->lg("V61 GPS -> phone #%u lat_e7=%d lon_e7=%d", gps_sent, lat_e7, lon_e7);
            continue;
        }
        ev.n = outer.n = item.n = 0; /* pb_* appends only the encoded bytes */
        ts = mono_us();
        pb_var(&ev, (1UL << 3)); pb_var(&ev, (unsigned long)(ts & 0xffffffffUL));   /* 32-bit us, wraps after 71 min */
        pb_u(&item, 1, (unsigned long)code);
        if (kind == CICAA_IN_KEY) { pb_u(&item, 2, val ? 1 : 0); pb_u(&item, 3, 0); pb_u(&item, 4, 0); pb_msg(&outer, 1, &item); pb_msg(&ev, 4, &outer); }
        else { pb_s32(&item, 2, val); pb_msg(&outer, 1, &item); pb_msg(&ev, 6, &outer); }
        send_msg(a, CH_INPUT, 0, 0x8001, ev.b, ev.n);
        /* Each logger call opens and closes a file. Sample bursts without
         * losing the worst queue delay, or suppressing slow events. */
        {
            unsigned long delay = (unsigned long)(mono_us() - queued);
            if (delay > a->input_max_us) a->input_max_us = delay;
            ++a->input_count;
            if (a->input_count == 1 || !(a->input_count % 32) || delay >= 40000) {
                a->lg("V49 input kind=%d code=%d val=%d queue_to_send_us=%lu count=%lu max_us=%lu",
                      kind, code, val, delay, a->input_count, a->input_max_us);
                a->input_max_us = 0;
            }
        }
    }
}
static void input_drain(aa_t *a)
{
    input_events(a);
    mic_poll(a);
    vack_poll(a);
    {   /* IDR request of a (re)attached cicaalive: answered here, every <= 100 ms. 1.0 only
           checked it in on_video(), i.e. when the phone sent a frame - which it does not do
           while the screen is static, so the picture stayed black after a display restart. */
        int idr = av_native_want_idr();
        if (idr || g_proj_req) {
            pb_t f; g_proj_req = 0; g_proj = 1;
            if (idr) {                     /* NATIVE -> PROJECTED forces a fresh IDR */
                memset(&f, 0, sizeof f); pb_u(&f, 1, 2); pb_u(&f, 2, 0);
                send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, f.b, f.n);
            }
            memset(&f, 0, sizeof f); pb_u(&f, 1, 1); pb_u(&f, 2, 0);
            send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, f.b, f.n);
            a->lg("V49 focus PROJECTED (plugin / IDR request)");
        }
    }
}
static int dispatch(aa_t *a, int *stage, char *summary, size_t sn)
{
    int ch = a->msg_ch, id;
    const unsigned char *b;
    size_t n;
    pb_t r;
    if (a->msgn < 2) return 0;
    id = (a->msg[0] << 8) | a->msg[1];
    b = a->msg + 2; n = a->msgn - 2;
    memset(&r, 0, sizeof r);
    if (aa_audio[0].active && ch == CH_VIDEO && (id == AV_MEDIA || id == AV_MEDIA_TS))
        music.video += n;
    if (!((ch == CH_VIDEO || (ch >= 4 && ch <= 6)) &&
          (id == AV_MEDIA || id == AV_MEDIA_TS)))
        a->lg("AA rx ch=%d flags=0x%02x msg=0x%04x %s len=%u", ch, a->msg_flags, id,
              ch == CH_CONTROL || (a->msg_flags & F_CONTROL) ? ctlname(id) : "service", (unsigned)n);
    if ((a->msg_flags & F_CONTROL) && id == M_CH_OPEN_REQ) {     /* channel open on service channel */
        if (ch >= 4 && ch <= 6 && audio_open(a,ch)) {
            pb_u(&r,1,1);send_msg(a,ch,1,M_CH_OPEN_RESP,r.b,r.n);return 1;
        }
        pb_u(&r, 1, 0);                                         /* STATUS OK */
        send_msg(a, ch, 1, M_CH_OPEN_RESP, r.b, r.n);
        a->lg("AA channel %d opened", ch);
        if (ch == CH_SENSOR) send_sensor_events(a);
        return 0;
    }
    if (ch == CH_CONTROL) {
        switch (id) {
        case M_SD_REQ:
            hexline(a, "AA SD request", b, n);
            if (send_sd_response(a)) return 1;
            if (*stage < 4) *stage = 4;
            snprintf(summary, sn, "SD answered; waiting for channels");
            return 0;
        case M_PING_REQ: {
            unsigned long long ts64 = 0; int has_ts = 0;
            if (pb_uint64(b, n, 1, &ts64, &has_ts)) ts64 = 0;
            pb_u64(&r, 1, has_ts ? ts64 : 0ULL);   /* echo phone timestamp */
            send_msg(a, CH_CONTROL, 0, M_PING_RESP, r.b, r.n);
            return 0;
        }
        case M_AUDIO_FOCUS_REQ: {
            unsigned long focus;int present;unsigned state;
            if(audio_uint(b,n,1,&focus,&present) || !present || focus<1 || focus>4) return 1;
            /* RELEASE=4 -> LOSS=3, GAIN_TRANSIENT=2, GAIN_NAVI=3 -> guidance=7. */
            state=focus==4?3:focus==3?7:(unsigned)focus;
            pb_u(&r,1,state);
            a->lg("AA audio focus request=%lu state=%u (usb_media=%d speech_want=%d)",focus,state,g_usb_media,g_speech_want);
            hexline(a, "AA audio focus body", b, n);
            return send_msg(a,CH_CONTROL,0,M_AUDIO_FOCUS_RESP,r.b,r.n)!=0;
        }
        case M_NAV_FOCUS_REQ:
            pb_u(&r, 1, 2);   /* PROJECTED */
            send_msg(a, CH_CONTROL, 0, M_NAV_FOCUS_RESP, r.b, r.n);
            return 0;
        case M_SHUTDOWN_REQ:
            send_msg(a, CH_CONTROL, 0, M_SHUTDOWN_RESP, 0, 0);
            a->lg("AA phone requested shutdown");
            return 1;
        case M_SHUTDOWN_RESP:                 /* answer to our Disconnect (V58) */
            a->lg("V58 phone confirmed shutdown");
            return 1;
        default:
            hexline(a, "AA ctrl body", b, n);
            return 0;
        }
    }
    if (ch >= 4 && ch <= 6) return audio_dispatch(a,ch,id,b,n);
    if (ch == 7) return microphone_dispatch(a,id,b,n);
    if (ch == CH_MEDIA_STATUS) return media_status_dispatch(a, id, b, n);
    if (ch == CH_SENSOR && id == SENSOR_START_REQ) {
        pb_u(&r, 1, 0);
        send_msg(a, CH_SENSOR, 0, SENSOR_START_RESP, r.b, r.n);
        send_sensor_events(a);
        return 0;
    }
    if (ch == CH_INPUT && id == INPUT_BINDING_REQ) {
        pb_u(&r, 1, 0);
        send_msg(a, CH_INPUT, 0, INPUT_BINDING_RESP, r.b, r.n);
        if (*stage < 5) *stage = 5;
        return 0;
    }
    if (ch == CH_VIDEO) {
        if (id == AV_SETUP_REQ) {
            hexline(a, "AA video setup", b, n);
            pb_u(&r, 1, 2);   /* MEDIA_STATUS READY [I] */
            pb_u(&r, 2, 1);   /* max_unacked */
            pb_u(&r, 3, 0);   /* configs: index 0 */
            send_msg(a, CH_VIDEO, 0, AV_SETUP_RESP, r.b, r.n);
            memset(&r, 0, sizeof r);
            pb_u(&r, 1, 1);   /* VIDEO_FOCUS_MODE FOCUSED */
            pb_u(&r, 2, 0);   /* unrequested=false */
            send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, r.b, r.n);
            a->lg("AA video setup answered + focus given");
            return 0;
        }
        if (id == AV_START) {
            unsigned long vs = 0; int has_vs = 0;
            hexline(a, "AA video start", b, n);
            /* field 1 = session id (int32 varint) */
            if (!audio_uint(b, n, 1, &vs, &has_vs) && has_vs && vs <= 0x7fffffffUL) a->vsession = (int)vs;
            else a->vsession = 0;
            if (av_open(a->lg, a->hd ? 1280 : 800, a->hd ? 720 : 480)) { snprintf(summary,sn,"V13 adapter not available"); return 1; }
            if (*stage < 6) *stage = 6;
            snprintf(summary, sn, "VIDEO START session %d", a->vsession);
            return 0;
        }
        if (id == AV_STOP) { av_close(); a->lg("AA video stop + V13 adapter closed"); return 0; }
        if (id == AV_VIDEO_FOCUS_REQ) {
            /* v49: VideoFocusRequest {1 disp, 2 mode, 3 reason}; mode 2 = NATIVE =
             * user pressed the AA "exit to car" button. */
            unsigned long mode = 0; int has = 0;
            hexline(a, "AA video focus request", b, n);
            if (audio_uint(b, n, 2, &mode, &has) || !has) mode = 1;
            g_proj = (mode == 2) ? 0 : 1;
            pb_u(&r, 1, g_proj ? 1 : 2); pb_u(&r, 2, 0);
            send_msg(a, CH_VIDEO, 0, AV_VIDEO_FOCUS_IND, r.b, r.n);
            a->lg("V49 video focus -> %s", g_proj ? "PROJECTED" : "NATIVE (exit to car)");
            return 0;
        }
        if (id == AV_MEDIA || id == AV_MEDIA_TS) {
            if (on_video(a, id, b, n)) { snprintf(summary,sn,"V13 video adapter error (see log)"); return 1; }
            if (*stage < 7) *stage = 7;
            snprintf(summary, sn, "VIDEO H.264 received: %lu frames, %lu bytes", a->vframes, a->vbytes);
            return 0;
        }
    }
    hexline(a, "AA unhandled body", b, n);
    return 0;
}

int aa_session(aa_transport_t *t, const aa_pki_t *pki, aa_log_fn lg, aa_status_fn st,
               char *summary, size_t sn)
{
    aa_t *a = &g_aa;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context rng;
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    mbedtls_ssl_config cfg;
    mbedtls_ssl_context ssl;
    unsigned char body[8];
    int stage = 0, rc, i, idle = 0;
    unsigned long status_frame = 0;
    char e[100];

    memset(a, 0, sizeof *a);
    g_aa_usb_err = 0;
    audio_reset();
    media_meta_reset();
    a->t = t; a->lg = lg; a->vfd = -1; a->cfd = -1;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&rng);
    mbedtls_x509_crt_init(&crt); mbedtls_pk_init(&key);
    mbedtls_ssl_config_init(&cfg); mbedtls_ssl_init(&ssl);
    snprintf(summary, sn, "no response from phone");

    /* 1. version */
    st("AA: VERSION_REQUEST");
    body[0] = 0; body[1] = 1; body[2] = 0; body[3] = 1;
    if (send_msg(a, CH_CONTROL, 0, M_VER_REQ, body, 4)) { lg("AA send version failed"); goto out; }
    rc = read_msg(a, 5000);
    if (rc != 1) { lg("AA no VERSION_RESPONSE rc=%d", rc); goto out; }
    hexline(a, "AA rx", a->msg, a->msgn);
    if (a->msgn >= 8 && ((a->msg[0] << 8) | a->msg[1]) == M_VER_RESP) {
        int maj = (a->msg[2] << 8) | a->msg[3], min = (a->msg[4] << 8) | a->msg[5];
        int stt = (a->msg[6] << 8) | a->msg[7];
        lg("AA VERSION_RESPONSE %d.%d status=%d (%s)", maj, min, stt, stt == 0 ? "MATCH" : "MISMATCH");
        snprintf(summary, sn, "version %d.%d %s", maj, min, stt == 0 ? "OK" : "MISMATCH");
        if (stt != 0) goto out;
        stage = 1;
    } else { lg("AA unexpected message instead of version"); goto out; }

    /* 2. TLS (head unit = client) */
    st("AA: TLS handshake");
    mbedtls_entropy_add_source(&ent, cicaa_entropy, 0, 32, MBEDTLS_ENTROPY_SOURCE_STRONG);
    if ((rc = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &ent, (const unsigned char *)"cicaa", 5))) { lg("AA drbg -0x%04x", -rc); goto out; }
    if ((rc = mbedtls_x509_crt_parse(&crt, pki->crt, pki->crt_len))) { mbedtls_strerror(rc, e, sizeof e); lg("AA HU cert parse -0x%04x %s", -rc, e); goto out; }
    if ((rc = mbedtls_pk_parse_key(&key, pki->key, pki->key_len, 0, 0, mbedtls_ctr_drbg_random, &rng))) { mbedtls_strerror(rc, e, sizeof e); lg("AA HU key parse -0x%04x %s", -rc, e); goto out; }
    {   char subj[160]; mbedtls_x509_dn_gets(subj, sizeof subj, &crt.subject);
        lg("AA HU cert (%s): %s", pki->origin, subj); }
    mbedtls_ssl_config_defaults(&cfg, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_min_tls_version(&cfg, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&cfg, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_authmode(&cfg, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_verify(&cfg, verify_any, a);
    mbedtls_ssl_conf_rng(&cfg, mbedtls_ctr_drbg_random, &rng);
    {   static const int suites[] = {MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                     MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                     MBEDTLS_TLS_RSA_WITH_AES_128_GCM_SHA256,
                                     MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, 0};
        mbedtls_ssl_conf_ciphersuites(&cfg, suites); }
    if ((rc = mbedtls_ssl_conf_own_cert(&cfg, &crt, &key))) { lg("AA own cert -0x%04x", -rc); goto out; }
    if ((rc = mbedtls_ssl_setup(&ssl, &cfg))) { lg("AA ssl setup -0x%04x", -rc); goto out; }
    mbedtls_ssl_set_bio(&ssl, a, bio_send, bio_recv, 0);
    for (i = 0; i < 60; ++i) {
        rc = mbedtls_ssl_handshake(&ssl);
        if (a->tout_n) {
            lg("AA tx SSL_HANDSHAKE %u bytes", (unsigned)a->tout_n);
            if (send_msg(a, CH_CONTROL, 0, M_SSL, a->tout, a->tout_n)) { lg("AA send ssl failed"); goto out; }
            a->tout_n = 0;
        }
        if (rc == 0) break;
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            mbedtls_strerror(rc, e, sizeof e);
            lg("AA TLS FAIL -0x%04x %s (phone alert = HU certificate rejected?)", -rc, e);
            snprintf(summary, sn, "version OK, TLS failed -0x%04x", -rc);
            goto out;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
            int r = read_msg(a, 8000);
            if (r != 1) { lg("AA TLS waiting phone rc=%d", r); snprintf(summary, sn, "version OK, TLS no response"); goto out; }
            if (a->msgn >= 2 && ((a->msg[0] << 8) | a->msg[1]) == M_SSL) {
                lg("AA rx SSL_HANDSHAKE %u bytes", (unsigned)(a->msgn - 2));
                tin_push(a, a->msg + 2, a->msgn - 2);
            } else hexline(a, "AA rx (no SSL) ", a->msg, a->msgn);
        }
    }
    if (rc != 0) { lg("AA TLS did not finish"); goto out; }
    lg("AA TLS_OK %s %s verify=0x%x", mbedtls_ssl_get_version(&ssl), mbedtls_ssl_get_ciphersuite(&ssl),
       (unsigned)mbedtls_ssl_get_verify_result(&ssl));
    (void)aa_gcm_fast_init();
    lg("AA GCM receive kernel: %s", aa_gcm_kernel());
    stage = 2;
    snprintf(summary, sn, "TLS OK %s", mbedtls_ssl_get_ciphersuite(&ssl));

    /* 3. AUTH_COMPLETE in clear; afterwards everything is encrypted */
    body[0] = 0x08; body[1] = 0x00;
    if (send_msg(a, CH_CONTROL, 0, M_AUTH, body, 2)) goto out;
    lg("AA tx AUTH_COMPLETE");
    stage = 3;
    a->ssl = &ssl;
    a->enc = 1;
#ifdef CICAA_HOST_TEST
    a->vfd = open("aa_video.h264", O_WRONLY | O_CREAT | O_TRUNC | 0x8000, 0644);
#else
    a->vfd = -1;   /* v49: no 16 MB HDD dump during live use */
#endif
#ifdef CICAA_HOST_TEST
    a->cfd = open("aa_video.cap", O_WRONLY | O_CREAT | O_TRUNC | 0x8000, 0644);
#else
    a->cfd = -1;
#endif
    if (a->cfd >= 0 && write(a->cfd, "CICCAP01", 8) == 8) a->cbytes = 8;
    else if (a->cfd >= 0) { close(a->cfd); a->cfd = -1; }
    st("AA: session active");

    /* Bound input and ACK polling latency independently of incoming video. */
    g_proj = 1; g_proj_req = 0;
    vack_init(a);
    for (i = 0; idle < 60000; ++i) {
        int r, wait_ms;
        if (av_failed()) { snprintf(summary,sn,"V13 video backend failure (see log)"); break; }
        unsigned long long tick = mono_us();
        input_drain(a);
        night_tick(a);
        if (mono_us() - tick >= 150000ULL)
            lg("AA slow input/poll %lu ms", (unsigned long)((mono_us()-tick)/1000ULL));
        wait_ms = vack_wait_ms();
        if (aa_audio[0].active) {
            unsigned long long start = mono_us();
            unsigned long elapsed;
            r = read_msg(a, wait_ms);
            elapsed = (unsigned long)(mono_us() - start);
            if (elapsed > music.max_read) music.max_read = elapsed;
        } else r = read_msg(a, wait_ms);
        if (r == 2) { idle = 0; continue; }
        if (r == 0) { idle += wait_ms; continue; }
        if (r < 0) {
            lg("AA session read rc=%d", r);
            g_aa_lost = 1;
            if (r == -1 && stage >= 7) g_aa_usb_err = 1;
            /* V61 (issue 45): a broken record (MAC failure, -4) only ends our read side; the
               write keys are still good. Without a goodbye the phone keeps this session open,
               keeps sending its frames and ignores the next TLS handshake until the cable is
               re-plugged. So ByeByeRequest is sent anyway (not after a USB error: nothing
               would get through). */
            if (r == -4) {
                pb_t ev; memset(&ev, 0, sizeof ev); pb_u(&ev, 1, 1);
                lg(send_msg(a, CH_CONTROL, 0, M_SHUTDOWN_REQ, ev.b, ev.n) ? "V61 session lost: SHUTDOWN_REQUEST failed"
                                                                         : "V61 session lost: SHUTDOWN_REQUEST sent");
                usleep(300000);
            }
            break;
        }
        idle = 0;
        tick = mono_us();
        if (dispatch(a, &stage, summary, sn)) break;
        if (mono_us() - tick >= 150000ULL)
            lg("AA slow dispatch ch=%d %lu ms", a->msg_ch, (unsigned long)((mono_us()-tick)/1000ULL));
        if (stage >= 7 && a->vframes != status_frame && a->vframes % 60 == 0) {
            char m[96];
            status_frame = a->vframes;
            snprintf(m, sizeof m, "AA: video %lu frames %lu KB", a->vframes, a->vbytes / 1024);
            st(m);
        }
    }
out:
    {
        int ch;
        lg("AA rx interleaved=%u pending=%u", a->interleaved, a->pending);
        for (ch = 0; ch < 256; ch++) free(a->frag[ch].data);
    }
    if (aa_audio[0].active) music_report(a, mono_us());
    mic_session_end();
    audio_close();
    media_meta_reset();
    av_close();
    if (a->vfd >= 0) close(a->vfd);
    if (a->cfd >= 0) close(a->cfd);
    lg("AA stage=%d summary=%s video_frames=%lu video_bytes=%lu cap_bytes=%lu", stage, summary, a->vframes, a->vbytes, a->cbytes);
    a->ssl = 0; a->enc = 0;
    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&cfg);
    mbedtls_pk_free(&key); mbedtls_x509_crt_free(&crt);
    mbedtls_ctr_drbg_free(&rng); mbedtls_entropy_free(&ent);
    return stage;
}
