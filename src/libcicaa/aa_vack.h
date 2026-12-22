/* aa_vack.h - Video ACK credit & frame-rate pacing state machine for libcicaa.
 * Included by aa_core.c after aa_t, send_msg, mono_us, and av_native_backlog.
 * One phone credit: pace only here; the display acknowledges completed pictures immediately.
 */
#ifndef AA_VACK_H
#define AA_VACK_H

#define VACK_MAX 2
#define VACK_HOLD_US 60000ULL
#define VACK_MAXFPS_FILE "/mnt/hbdebug/aap/maxfps.txt"
#define VACK_FPS30_FILE  "/mnt/hbdebug/aap/fps30.on"
static unsigned g_vack_pend;
static unsigned long g_vack_held, g_vack_forced, g_vack_sent, g_vack_busy;
static unsigned long long g_vack_since, g_vack_due;
static unsigned g_vack_period;

static int vack_maxfps(void)
{
    int fps = 25, v;
    FILE *f = fopen(VACK_FPS30_FILE, "r");
    if (f) { fps = 30; fclose(f); }
    f = fopen(VACK_MAXFPS_FILE, "r");
    if (f) { if (fscanf(f, "%d", &v) == 1 && (v == 0 || (v >= 5 && v <= 60))) fps = v; fclose(f); }
    return fps;
}

static void vack_init(aa_t *a)
{
    int fps = vack_maxfps();
    g_vack_period = fps ? (1000000u + fps / 2) / fps : 0;
    g_vack_due = g_vack_since = 0;
    g_vack_pend = g_vack_held = g_vack_forced = g_vack_sent = g_vack_busy = 0;
    a->lg("VACK maxfps %d period_us=%u backlog=%d direct L1", fps, g_vack_period, VACK_MAX);
}

static int vack_send(aa_t *a)
{
    unsigned long long now = mono_us();
    pb_t ack; memset(&ack, 0, sizeof ack);
    pb_u(&ack, 1, (unsigned long)a->vsession); pb_u(&ack, 2, 1);
    /* Recover at most one idle poll of jitter. After a stall or a forced
       early credit, start a new phase instead of sending catch-up bursts. */
    if (!g_vack_due || now < g_vack_due || now - g_vack_due > 5000ULL)
        g_vack_due = now;
    g_vack_due += g_vack_period;
    if (++g_vack_sent % 125 == 0)
        a->lg("VACK sent=%lu held=%lu busy_at_rx=%lu forced=%lu backlog=%d",
              g_vack_sent, g_vack_held, g_vack_busy, g_vack_forced, av_native_backlog());
    return send_msg(a, CH_VIDEO, 0, AV_ACK, ack.b, ack.n) ? -1 : 0;
}

/* Wait for USB or the next useful ACK poll. Round up to the transport's
 * millisecond resolution. Once due, a full DSP queue still needs polling,
 * bounded by the 60 ms credit deadline. Never spin on an expired timer. */
static int vack_wait_ms(void)
{
    unsigned long long now, end;
    if (!g_vack_pend) return 5;
    now = mono_us();
    end = g_vack_since + VACK_HOLD_US;
    if (g_vack_due > now && g_vack_due < end) end = g_vack_due;
    if (end <= now || (g_vack_due <= now && av_native_backlog() < VACK_MAX)) return 1;
    if (end - now >= 5000ULL) return 5;
    return (int)(((unsigned)(end - now) + 999u) / 1000u);
}

/* Release held ACKs once the DSP has caught up. */
static void vack_poll(aa_t *a)
{
    unsigned long long now;
    if (!g_vack_pend) return;
    now = mono_us();
    if (now - g_vack_since < VACK_HOLD_US) {
        if (now < g_vack_due || av_native_backlog() >= VACK_MAX) return;
    } else ++g_vack_forced;
    if (--g_vack_pend) g_vack_since = now;
    vack_send(a);
}

static int vack_on_frame(aa_t *a)
{
    unsigned long long now = mono_us();
    int busy = av_native_backlog() >= VACK_MAX;
    if (busy) ++g_vack_busy;
    if (g_vack_pend || busy || now < g_vack_due) {
        if (!g_vack_pend++) g_vack_since = now;
        ++g_vack_held;
    } else if (vack_send(a)) return -1;
    return 0;
}

#endif
