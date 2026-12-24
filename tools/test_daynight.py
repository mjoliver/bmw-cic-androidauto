"""daynight.txt "sun": the production code of aa_night.h and aa_core.c against NOAA's sun height, clocks and settings."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
src = (root / "src/libcicaa/aa_core.c").read_text(encoding="utf-8")
start = src.index("#define NIGHT_CHECK_US")
end = src.index("static int send_sd_response(aa_t *a)", start)
for call in ("    night_begin(a);\n", "        night_tick(a);\n", "    if (g_night.on) night_send(a);\n",
             "    if (g_night.on) { memset(&item, 0, sizeof item); pb_u(&item, 1, 10); pb_msg(&sub, 1, &item); }\n"):
    assert src.count(call) == 1, call
# The position is stored before gps.txt "off" and "no video yet" drop it.
loc = src.index("if (kind == CICAA_IN_LOCATION)")
assert loc < src.index("g_night.have_pos = 1", loc) < src.index("g_gps_off) continue", loc)
code = r"""
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aa_night.h"
#define R (3.14159265358979323846 / 180)
typedef struct { int vframes; void (*lg)(const char*, ...); } aa_t;
typedef struct { unsigned char b[16]; int n; } pb_t;
enum { CH_SENSOR = 2, SENSOR_EVENT = 0x8003 };
static const char *file; static long wall; static unsigned long long tick; static int sent, last = -1;
static int read_small(const char *path, char *b, int size)
{
    (void)path; if (!file) return 0;
    strncpy(b, file, size - 1); b[size - 1] = 0; return (int)strlen(b);
}
static unsigned long long mono_us(void) { return tick; }
static void lg(const char *m, ...) { (void)m; }
static void pb_u(pb_t *p, int f, unsigned long v) { assert(f == 1); p->b[0] = (unsigned char)v; p->n = 1; }
static void pb_msg(pb_t *p, int f, const pb_t *s) { assert(f == 10); *p = *s; }
static int send_msg(aa_t *a, int c, int f, int id, const void *b, int n)
{ (void)a; assert(c == CH_SENSOR && !f && id == SENSOR_EVENT && n == 1); ++sent; last = *(const unsigned char*)b; return 0; }
static time_t fake_time(time_t *t) { (void)t; return wall; }        /* the CIC: local time kept as if it were UTC */
static struct tm *fake_local(const time_t *t, struct tm *tm) { *tm = *gmtime(t); return tm; }
#define AAP_DAYNIGHT_TXT "daynight.txt"
#define time fake_time
#define localtime_r fake_local
""" + src[start:end] + r"""
#undef time
static double noaa(long utc, double lat, double lon)                 /* degrees, no refraction */
{
    double jd = utc / 86400.0 + 2440587.5, t = (jd - 2451545) / 36525;
    double l0 = fmod(280.46646 + t * (36000.76983 + t * 0.0003032), 360), m = 357.52911 + t * (35999.05029 - 0.0001537 * t);
    double c = sin(m * R) * (1.914602 - t * (0.004817 + 0.000014 * t)) + sin(2 * m * R) * (0.019993 - 0.000101 * t) + sin(3 * m * R) * 0.000289;
    double om = 125.04 - 1934.136 * t, la = l0 + c - 0.00569 - 0.00478 * sin(om * R), ec = 0.016708634 - t * 0.000042037;
    double ob = 23 + (26 + (21.448 - t * 46.815) / 60) / 60 + 0.00256 * cos(om * R), de = asin(sin(ob * R) * sin(la * R));
    double y = pow(tan(ob / 2 * R), 2);
    double eq = 4 / R * (y * sin(2 * l0 * R) - 2 * ec * sin(m * R) + 4 * ec * y * sin(m * R) * cos(2 * l0 * R) - 0.5 * y * y * sin(4 * l0 * R) - 1.25 * ec * ec * sin(2 * m * R));
    double ha = fmod((utc % 86400) / 60.0 + eq + 4 * lon, 1440) / 4 - 180;
    return asin(sin(lat * R) * sin(de) + cos(lat * R) * cos(de) * cos(ha * R)) / R;
}
static long at(int y, int m, int d, int h, int mi) { return night_days(y, m, d) * 86400L + h * 3600L + mi * 60L; }
static void begin(aa_t *a, const char *f, int tz, int dst)
{ file = f; night_begin(a); assert(g_night.on && g_night.tz == tz && g_night.dst == dst); }
int main(void)
{
    aa_t aa = {1, lg}, *a = &aa; int i, s;
    srand(1);
    for (i = 0; i < 200000; ++i) {
        long t = at(2025, 1, 1, 0, 0) + (long)(rand() / (double)RAND_MAX * 35 * 365.25 * 86400);
        double la = rand() / (double)RAND_MAX * 130 - 60, lo = rand() / (double)RAND_MAX * 360 - 180;
        assert(fabs(asin(night_sun(t, la, lo)) / R - noaa(t, la, lo)) < 0.05);
    }
    assert(night_days(1970, 1, 1) == 0 && night_days(2026, 12, 22) == 20809);
    {   /* local clock -> minutes ahead of UTC around both EU/UK changes of 2026 (29 March, 25 October) */
        static const int c[][6] = {{3,29,1,59,60}, {3,29,3,0,120}, {7,1,12,0,120}, {10,25,1,59,120}, {10,25,3,0,60}, {1,1,0,30,60}};
        for (i = 0; i < 6; ++i) {
            long w = at(2026, c[i][0], c[i][1], c[i][2], c[i][3]);
            assert(w - night_utc(2026, c[i][0], c[i][1], c[i][2], c[i][3], 0, 60, 1) == c[i][4] * 60L);
        }
        assert(night_utc(2026, 7, 1, 12, 0, 0, -300, 0) == at(2026, 7, 1, 17, 0));
    }
    /* settings: only "sun" switches it on */
    wall = at(2026, 12, 22, 12, 0);
    file = 0; night_begin(a); assert(!g_night.on);
    file = ""; night_begin(a); assert(!g_night.on);
    file = "car"; night_begin(a); assert(!g_night.on);
    night_tick(a); assert(!sent);
    begin(a, "sun\r\n", 60, 1); begin(a, " Sun 0\n", 0, 1); begin(a, "sun -300 fixed", -300, 0); begin(a, "sun 9999", 60, 1);
    wall = at(1970, 1, 1, 0, 5); file = "sun"; night_begin(a); assert(!g_night.on);       /* clock not set yet */
    /* a day in steps of 10 s at 52 N 5 E: one change to day and one to night, one message each */
    g_night.have_pos = 1; g_night.lat = 52; g_night.lon = 5;
    wall = at(2026, 12, 22, 0, 0); begin(a, "sun", 60, 1); night_send(a); assert(sent == 1 && last == 1);
    for (s = 0; s < 86400; s += 10) {
        int before = sent;
        wall = at(2026, 12, 22, 0, 0) + s; tick += NIGHT_CHECK_US; night_tick(a);
        if (sent != before && sent == 2) assert(last == 0 && s > 8 * 3600 && s < 9 * 3600);
        if (sent != before && sent == 3) assert(last == 1 && s > 16 * 3600 && s < 17 * 3600);
    }
    assert(sent == 3);
    /* not before video, not twice within 10 s */
    wall = at(2026, 12, 23, 12, 0); aa.vframes = 0; tick += NIGHT_CHECK_US; night_tick(a); assert(sent == 3);
    aa.vframes = 1; night_tick(a); assert(sent == 4 && last == 0);
    wall = at(2026, 12, 23, 23, 0); tick += NIGHT_CHECK_US - 1; night_tick(a); assert(sent == 4);
    ++tick; night_tick(a); assert(sent == 5 && last == 1);
    puts("PASS day/night from the sun: height against NOAA, EU/UK clock changes, daynight.txt, one message per change");
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    c = Path(tmp) / "t.c"; exe = Path(tmp) / "t"
    c.write_text(code)
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src/libcicaa"), str(c), "-o", str(exe), "-lm"], check=True)
    subprocess.run([str(exe)], check=True)
