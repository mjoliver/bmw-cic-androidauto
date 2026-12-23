/* aa_proto.h - Self-contained protobuf wire encoder/decoder for Android Auto messages.
 * Freestanding C89/C99 compatible (QNX 6.3.0 SH-4 gcc 3.3.5 and host tests).
 */
#ifndef AA_PROTO_H
#define AA_PROTO_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct { unsigned char b[2048]; size_t n; } pb_t;

static void pb_var(pb_t *p, unsigned long v)
{
    do {
        unsigned char c = (unsigned char)(v & 0x7fu);
        v >>= 7;
        p->b[p->n++] = (unsigned char)(c | (v ? 0x80u : 0u));
    } while (v);
}

static void pb_u(pb_t *p, int f, unsigned long v)
{
    pb_var(p, (unsigned long)f << 3);
    pb_var(p, v);
}

static void pb_s32(pb_t *p, int f, int v)          /* int32 varint, negative = 10 bytes */
{
    unsigned long lo = (unsigned long)v;
    int i;
    pb_var(p, (unsigned long)f << 3);
    if (v >= 0) { pb_var(p, lo); return; }
    for (i = 0; i < 4; ++i) { p->b[p->n++] = (unsigned char)((lo & 0x7fu) | 0x80u); lo >>= 7; }
    p->b[p->n++] = (unsigned char)((lo & 0x0fu) | 0x70u | 0x80u);
    for (i = 0; i < 4; ++i) p->b[p->n++] = 0xffu;
    p->b[p->n++] = 0x01u;
}

static void pb_bytes(pb_t *p, int f, const void *d, size_t n)
{
    pb_var(p, ((unsigned long)f << 3) | 2UL);
    pb_var(p, (unsigned long)n);
    if (n) memcpy(p->b + p->n, d, n);
    p->n += n;
}

static void pb_str(pb_t *p, int f, const char *s)
{
    pb_bytes(p, f, s, strlen(s));
}

static void pb_msg(pb_t *p, int f, const pb_t *m)
{
    pb_bytes(p, f, m->b, m->n);
}

static void pb_u64(pb_t *p, int f, unsigned long long v)
{
    pb_var(p, (unsigned long)f << 3);
    do {
        unsigned char c = (unsigned char)(v & 0x7fu);
        v >>= 7;
        p->b[p->n++] = (unsigned char)(c | (v ? 0x80u : 0u));
    } while (v);
}

static int pb_var64(const unsigned char *b, size_t n, size_t *o, unsigned long long *v)
{
    unsigned i;
    *v = 0;
    for (i = 0; i < 10; ++i) {
        unsigned c;
        if (*o >= n) return -1;
        c = b[(*o)++];
        if (i == 9 && (c & 0xfeu)) return -1;
        *v |= (unsigned long long)(c & 127u) << (7 * i);
        if (!(c & 128u)) return 0;
    }
    return -1;
}

static int pb_uint64(const unsigned char *b, size_t n, unsigned f, unsigned long long *v, int *present)
{
    size_t o = 0;
    unsigned long long k, x;
    *v = 0;
    *present = 0;
    while (o < n) {
        if (pb_var64(b, n, &o, &k) || !(k >> 3) || (k >> 3) > 0x1fffffffULL) return -1;
        if ((k & 7u) == 0) {
            if (pb_var64(b, n, &o, &x)) return -1;
            if ((k >> 3) == f) { *v = x; *present = 1; }
        } else {
            if ((k >> 3) == f) return -1;
            if ((k & 7u) == 2) { if (pb_var64(b, n, &o, &x)) return -1; }
            else if ((k & 7u) == 1) x = 8;
            else if ((k & 7u) == 5) x = 4;
            else return -1;
            if (x > (unsigned long long)(n - o)) return -1;
            o += (size_t)x;
        }
    }
    return 0;
}

/* Decode a UTF-8 string field f into out[0..cap-1] (control bytes < 0x20 sanitized to spaces, trimmed). */
static int pb_string(const unsigned char *b, size_t n, unsigned f, char *out, size_t cap, int *present)
{
    size_t o = 0;
    unsigned long long k, x;
    if (!cap) return -1;
    out[0] = 0;
    *present = 0;
    while (o < n) {
        if (pb_var64(b, n, &o, &k) || !(k >> 3) || (k >> 3) > 0x1fffffffULL) return -1;
        if ((k & 7u) == 0) {
            if ((k >> 3) == f) return -1;
            if (pb_var64(b, n, &o, &x)) return -1;
        } else if ((k & 7u) == 2) {
            if (pb_var64(b, n, &o, &x) || x > (unsigned long long)(n - o)) return -1;
            if ((k >> 3) == f) {
                size_t i, w = 0, len = (size_t)x;
                for (i = 0; i < len && w + 1 < cap; ++i) {
                    unsigned char c = b[o + i];
                    if (c <= 0x20u || c == 0x7fu) {
                        if (w && out[w - 1] != ' ') out[w++] = ' ';
                    } else out[w++] = (char)c;
                }
                if (i < len && w) {
                    /* Truncated mid-field: avoid splitting a multi-byte UTF-8 sequence. */
                    size_t lead = w;
                    while (lead && ((unsigned char)out[lead - 1] & 0xC0u) == 0x80u) --lead;
                    if (lead && ((unsigned char)out[lead - 1] & 0x80u)) {
                        unsigned char b0 = (unsigned char)out[lead - 1];
                        size_t need = (b0 & 0xE0u) == 0xC0u ? 2u :
                                      (b0 & 0xF0u) == 0xE0u ? 3u :
                                      (b0 & 0xF8u) == 0xF0u ? 4u : 0u;
                        if (!need || (w - (lead - 1u)) < need) w = lead - 1u;
                    }
                }
                while (w && out[w - 1] == ' ') --w;
                out[w] = 0;
                *present = 1;
            }
            o += (size_t)x;
        } else if ((k & 7u) == 1) {
            if ((k >> 3) == f || 8 > n - o) return -1;
            o += 8;
        } else if ((k & 7u) == 5) {
            if ((k >> 3) == f || 4 > n - o) return -1;
            o += 4;
        } else return -1;
    }
    return 0;
}

/* Format MediaPlaybackMetadata (0x8003: field 1 = song, field 2 = artist) into line.
 * Playback state enum values vary across AA builds (1 = PLAYING in some, STOPPED in others),
 * so state is logged for diagnostics and never used to hide valid metadata. */
static void aa_media_meta_format(const char *artist, const char *song, int state, char *line, size_t cap)
{
    (void)state;
    if (!cap) return;
    if ((!song || !song[0]) && (!artist || !artist[0])) {
        line[0] = 0;
        return;
    }
    if (artist && artist[0] && song && song[0])
        snprintf(line, cap, "%s - %s", artist, song);
    else
        snprintf(line, cap, "%s", (song && song[0]) ? song : artist);
}

#endif
