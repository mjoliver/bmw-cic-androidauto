"""Host tests for aa_proto.h (Now Playing metadata + UTF-8 truncation) and C64x yuvpack.c."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
code = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "aa_proto.h"
#include "yuvpack.h"

int main(void) {
    /* 1. Protobuf MediaPlaybackMetadata (0x8003) & MediaPlaybackStatus (0x8001) */
    pb_t m;
    char song[64], artist[48], line[120];
    int has_s = 0, has_a = 0, has_u = 0;
    unsigned long long st = 0;

    memset(&m, 0, sizeof m);
    pb_str(&m, 1, "  Sultans\nof\tSwing \r\n");
    pb_str(&m, 2, "Dire Straits");
    pb_str(&m, 3, "Dire Straits (1978)");
    pb_u(&m, 4, 240);
    assert(pb_string(m.b, m.n, 1, song, sizeof song, &has_s) == 0 && has_s);
    assert(pb_string(m.b, m.n, 2, artist, sizeof artist, &has_a) == 0 && has_a);
    assert(strcmp(song, "Sultans of Swing") == 0);
    assert(strcmp(artist, "Dire Straits") == 0);
    aa_media_meta_format(artist, song, 2, line, sizeof line);
    assert(strcmp(line, "Dire Straits - Sultans of Swing") == 0);
    /* State enum varies across AA versions (1 is PLAYING in some builds): never clear on state alone */
    aa_media_meta_format(artist, song, 1, line, sizeof line);
    assert(strcmp(line, "Dire Straits - Sultans of Swing") == 0);
    /* Empty metadata clears display */
    aa_media_meta_format("", "", 2, line, sizeof line);
    assert(line[0] == 0);
    /* Single-field metadata formats cleanly without separator */
    aa_media_meta_format("", song, 0, line, sizeof line);
    assert(strcmp(line, "Sultans of Swing") == 0);
    aa_media_meta_format(artist, "", 0, line, sizeof line);
    assert(strcmp(line, "Dire Straits") == 0);

    /* Multi-byte UTF-8 truncation must never leave split sequences */
    {
        char small5[5], small6[6], em8[8], em10[10];
        memset(&m, 0, sizeof m);
        pb_str(&m, 1, "Caf\xc3\xa9!");
        pb_str(&m, 2, "Rock \xf0\x9f\x8e\xb8 Live");
        /* cap=5 would cut between C3 and A9 -> backtrack to "Caf" */
        assert(pb_string(m.b, m.n, 1, small5, sizeof small5, &has_s) == 0 && has_s);
        assert(strcmp(small5, "Caf") == 0);
        /* cap=6 fits complete "Café" (5 bytes + NUL) before '!' */
        assert(pb_string(m.b, m.n, 1, small6, sizeof small6, &has_s) == 0 && has_s);
        assert(strcmp(small6, "Caf\xc3\xa9") == 0);
        /* cap=8 would cut mid-emoji (F0 9F) -> strip incomplete emoji AND trim trailing space */
        assert(pb_string(m.b, m.n, 2, em8, sizeof em8, &has_a) == 0 && has_a);
        assert(strcmp(em8, "Rock") == 0);
        /* cap=10 fits "Rock " (5) + 4-byte emoji (4) + NUL */
        assert(pb_string(m.b, m.n, 2, em10, sizeof em10, &has_a) == 0 && has_a);
        assert(strcmp(em10, "Rock \xf0\x9f\x8e\xb8") == 0);
    }

    /* Truncated protobuf rejected cleanly */
    memset(&m, 0, sizeof m);
    pb_str(&m, 1, "Track");
    pb_str(&m, 2, "Artist Name");
    assert(pb_string(m.b, m.n - 3, 2, artist, sizeof artist, &has_a) == -1);

    /* 64-bit ping varint, signed 32-bit negative varint, and nested pb_msg round-trip */
    {
        pb_t sub;
        unsigned long long s32v = 0;
        int has_s32 = 0;
        memset(&m, 0, sizeof m);
        memset(&sub, 0, sizeof sub);
        pb_u64(&m, 1, 0x123456789abcdef0ULL);
        pb_s32(&sub, 2, -123456789);
        pb_s32(&sub, 3, 42);
        pb_msg(&m, 2, &sub);
        assert(pb_uint64(m.b, m.n, 1, &st, &has_u) == 0 && has_u && st == 0x123456789abcdef0ULL);
        assert(pb_uint64(sub.b, sub.n, 2, &s32v, &has_s32) == 0 && has_s32 && (int)(uint32_t)s32v == -123456789);
        assert(pb_uint64(sub.b, sub.n, 3, &s32v, &has_s32) == 0 && has_s32 && s32v == 42ULL);
    }

    /* 2. C64x yuvpack full-speed path bit-exactness across all 5 transforms & 8 layouts */
    static uint8_t y[16 * 34], uv[8 * 34];
    static uint8_t fast_out[16 * 80] __attribute__((aligned(8)));
    static uint8_t ref_out[16 * 80] __attribute__((aligned(8)));
    uint32_t seed = 0x9e3779b9u, i, inf, in709, lim, lay;
    for (i = 0; i < sizeof y; ++i) { seed = seed * 1664525u + 1013904223u; y[i] = (uint8_t)(seed >> 24); }
    for (i = 0; i < sizeof uv; ++i) { seed = seed * 1664525u + 1013904223u; uv[i] = (uint8_t)(seed >> 24); }

    for (inf = 0; inf <= 1; ++inf) {
        for (in709 = 0; in709 <= 1; ++in709) {
            for (lim = 0; lim <= 1; ++lim) {
                uint32_t fl = 0;
                const yuvpack_xform_t *xf = yuvpack_xform((int)inf, (int)in709, (int)lim, &fl);
                for (lay = 0; lay < 8; ++lay) {
                    /* Width 22 = 2 SIMD blocks (16 px) + 3 scalar tail pairs (6 px), unaligned source +1 */
                    uint32_t s1[4] = {0}, s2[4] = {0};
                    memset(fast_out, 0xaa, sizeof fast_out);
                    memset(ref_out, 0x55, sizeof ref_out);
                    yuvpack_rows_sum(y + 1, uv + 2, 34, 34, 22, 8, fast_out, 64, xf, lay, s1);
                    yuvpack_rows_ref(y + 1, uv + 2, 34, 34, 22, 8, ref_out, 64, xf, lay);
                    for (i = 0; i < 8; ++i)
                        assert(memcmp(fast_out + i * 64, ref_out + i * 64, 44) == 0);
                    /* Mutate chroma row 0 and confirm dirty-tile checksum invalidates */
                    uv[2] ^= 0x40u;
                    yuvpack_rows_sum(y + 1, uv + 2, 34, 34, 22, 2, fast_out, 64, xf, lay, s2);
                    uv[2] ^= 0x40u;
                    {
                        uint32_t s0[4] = {0};
                        yuvpack_rows_sum(y + 1, uv + 2, 34, 34, 22, 2, ref_out, 64, xf, lay, s0);
                        assert(memcmp(s0, s2, sizeof s0) != 0);
                    }
                }
            }
        }
    }
    assert(yuvpack_fallbacks() == 0);
    puts("PASS aa_proto Now Playing metadata + UTF-8 truncation + C64x yuvpack bit-exactness");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "proto_vfilt.exe"
    subprocess.run([
        "gcc", "-O2", "-Wall", "-Werror", "-Wno-unknown-pragmas",
        "-I", str(root / "src/libcicaa"),
        "-I", str(root / "src/c64avc/shim/c64x"),
        "-x", "c", "-",
        str(root / "src/c64avc/shim/c64x/yuvpack.c"),
        "-o", str(exe),
    ], input=code.encode(), check=True)
    subprocess.run([str(exe)], check=True)
