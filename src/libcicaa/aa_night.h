/* Day or night from the sun's height at the CIC's position, for daynight.txt "sun". Included by aa_core.c only.
 *
 * Clock: the CIC keeps local time (seen in the slogs of three drives on one E90, in winter) and sets it 5 to 18 s
 * after the start, so the offset to UTC has to be known: see daynight.txt in aap_paths.h.
 * libcicaa links no libm, so the few sines are done here (against NOAA's formulas: at most 0.012 degrees). */
#ifndef AA_NIGHT_H
#define AA_NIGHT_H
#include <time.h>

#define NIGHT_PI 3.14159265358979323846
static double night_sin(double deg)
{
    double x, x2; long k = (long)(deg / 360.0);
    deg -= 360.0 * (double)k;                      /* -360..360 */
    if (deg > 180.0) deg -= 360.0; else if (deg < -180.0) deg += 360.0;
    if (deg > 90.0) deg = 180.0 - deg; else if (deg < -90.0) deg = -180.0 - deg;
    x = deg * (NIGHT_PI / 180.0); x2 = x * x;
    return x * (1.0 - x2 / 6.0 * (1.0 - x2 / 20.0 * (1.0 - x2 / 42.0 * (1.0 - x2 / 72.0 * (1.0 - x2 / 110.0)))));
}
static double night_cos(double deg) { return night_sin(deg + 90.0); }

/* days since 1970-01-01 of a date */
static long night_days(int y, int m, int d)
{
    long era, yoe, doy;
    y -= m <= 2; era = y / 400; yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097L + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468L;
}
/* The last Sunday of a month with 31 days, as days since 1970 (a Thursday). */
static long night_last_sunday(int y, int m)
{
    long d = night_days(y, m, 31);
    return d - (d + 4) % 7;
}
/* Local wall clock -> UTC seconds. EU/UK summer time: last Sunday of March to last Sunday of October, 01:00 UTC. */
static long night_utc(int y, int mon, int d, int h, int mi, int s, int winter_min, int eu_dst)
{
    long t = night_days(y, mon, d) * 86400L + h * 3600L + mi * 60L + s - winter_min * 60L;
    if (eu_dst && t - 3600L >= night_last_sunday(y, 3) * 86400L + 3600L && t - 3600L < night_last_sunday(y, 10) * 86400L + 3600L)
        t -= 3600L;
    return t;
}
/* sine of the sun's height, good to about 0.01 degree */
static double night_sun(long utc, double lat, double lon)
{
    double d = (double)utc / 86400.0 - 10957.5;
    double g = 357.529 + 0.98560028 * d;
    double l = 280.459 + 0.98564736 * d + 1.915 * night_sin(g) + 0.020 * night_sin(2.0 * g);
    double e = 23.439 - 0.00000036 * d;
    double lst = 280.46061837 + 360.98564736629 * d + lon;
    double x = night_cos(l), y = night_cos(e) * night_sin(l), z = night_sin(e) * night_sin(l);
    return night_sin(lat) * z + night_cos(lat) * (x * night_cos(lst) + y * night_sin(lst));
}
/* Night below -2 degrees, day above -1; in between it stays as it was (last < 0: not known yet). */
static int night_from_sun(double sine, int last)
{
    if (sine < -0.0348995) return 1;
    if (sine > -0.0174524) return 0;
    return last < 0 ? 1 : last;
}
#endif
