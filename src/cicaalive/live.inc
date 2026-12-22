/* ---------------- video live loop ----------------
 * Video-only c64avc + Carmine L1 route: audio plays via aadsp (dra300) or Bluetooth. */
static int g_vmode;                /* 0 PTS+vlead, 1 no PTS, 2 PTS -1 (experimental) */
static unsigned long g_pts_clamped;   /* pictures whose PTS was pulled back to the DSP clock */
static int g_vonly = 1;                /* "vonly": no audio track; c64avc + L1 displays frames immediately */
static uint64_t g_vonly_idr_us;    /* first IDR of this DSP session (0 = not yet) */
#define VONLY_WAIT_US 3000000u     /* wait window before marking clock free-running */
#define LAG_MAX_US 400000u          /* a picture this late (since arrival) -> skip to a fresh IDR */
#define IDR_RETRY_US 2000000u       /* limit requests, not jumps to an IDR already available */
static unsigned long g_lag_drops;
static uint64_t g_vid_last_us;   /* last picture sent */
static unsigned long g_lag_jumps, g_lag_jump_pics;
/* PACE-style catch-up (the CarPlay port's "jumps"): the newest IDR already queued in the ring
   between rp and wp, so a late reader jumps to it at once instead of waiting a phone round
   trip for a new one. Returns its offset, or (uint32_t)-1; *skip = records before it. */
static uint32_t ring_newest_idr(const unsigned char *rbuf, uint32_t size, uint32_t rp, uint32_t wp, uint32_t *skip)
{
    uint32_t best = (uint32_t)-1, n = 0, guard = 0; ring_rec h;
    *skip = 0;
    while (rp != wp && guard++ < 4096) {
        if (size - rp < sizeof h) { rp = 0; continue; }
        memcpy(&h, rbuf + rp, sizeof h);
        if (h.kind == REC_WRAP) { rp = 0; continue; }
        if (h.kind != REC_FRAME || h.len > size / 2 || h.len > size - rp - sizeof h) break;
        if (h.idr && n) { best = rp; *skip = n; }
        n++;
        rp = (rp + (uint32_t)((sizeof h + h.len + 3) & ~3u)) % size;
    }
    return best;
}
static uint32_t g_rec_taken;        /* ring records consumed (frames_in counts the same) */
static uint64_t g_vid_gap_us;
static int g_flowctl = 1;             /* "flowctl": wait while the DSP has >= FC_LIMIT pictures pending */
#define FC_LIMIT   2u
#define FC_WAIT_US 250000u         /* longer: catch up (resync) instead of waiting more */
static unsigned long g_fc_waits, g_fc_sent;
/* Video flow control as the CarPlay port (cpl/src/dsp/cicaalive/live.inc vflow/vpics): a picture is done once the
 * DSP decoded it (mailbox +0x70) or once shown (clock block disp_pts), whichever comes first. The next picture waits
 * in the host ring while VF_PICS pictures or VF_KB are on the way; without progress for VF_SLOW_US the byte cap
 * relaxes, after VF_STUCK_US flow control is off until a picture completes again. Nothing is ever dropped here. */
#define VF_N 256u
#define VF_PICS 3u
#define VF_KB 600u
#define VF_FULL_KB 940u
#define VF_SLOW_US 1500000u
#define VF_STUCK_US 3000000u
#define CU_ASK_US 700000u            /* LAG: an IDR asked at most this often (pictures keep going meanwhile) */
static struct { uint32_t pts[VF_N]; uint64_t end[VF_N]; unsigned w, r; uint64_t sent, done, last_pop; uint32_t disp, dsess, ddec;
                int dok, off; unsigned long pops, holds, offs; uint64_t hold_max; } g_vf;
static void vf_reset(uint64_t now) { memset(&g_vf, 0, sizeof g_vf); g_vf.last_pop = now; }
static void vf_sent(uint32_t pts_us, uint32_t bytes, uint64_t now)
{
    g_vf.sent += bytes;
    if (g_vf.w - g_vf.r >= VF_N) { g_vf.done = g_vf.end[g_vf.r % VF_N]; g_vf.r++; }
    if (g_vf.w == g_vf.r) g_vf.last_pop = now;
    g_vf.pts[g_vf.w % VF_N] = (uint32_t)((uint64_t)pts_us * 45u / 1000u); g_vf.end[g_vf.w % VF_N] = g_vf.sent; g_vf.w++;
}
static void vf_done(unsigned r, uint64_t now)
{
    g_vf.done = g_vf.end[(r - 1) % VF_N]; g_vf.r = r; g_vf.last_pop = now; g_vf.pops++;
    if (g_vf.off) { g_vf.off = 0; lg("VFLOW on again: the DSP completes pictures"); }
}
static void vf_poll(uint64_t now)
{
    uint32_t dec, q;
    if (cm.ready && !cpr_decoded(&dec)) {
        if (!g_vf.dok || g_vf.dsess != cpr.session) { g_vf.dok = 1; g_vf.dsess = cpr.session; g_vf.ddec = dec; }
        else {
            uint32_t nd = dec - g_vf.ddec;
            if (nd && nd <= 2u * VF_N) { q = g_vf.w - g_vf.r; if (q) vf_done(g_vf.r + (nd < q ? nd : q), now); }
            g_vf.ddec = dec;
        }
    }
    if (cpr.mbx) {   /* clock block disp_pts (45 kHz): that picture and all before it are shown */
        volatile uint32_t *k = cpr.mbx + 0xa0 / 4;
        uint32_t disp = k[11];
        if (k[0] == 0x44435043u && k[14] == cpr.session && disp != 0xffffffffu && disp != g_vf.disp) {
            unsigned i;
            g_vf.disp = disp;
            for (i = g_vf.w; i != g_vf.r; ) {
                int32_t df = (int32_t)(g_vf.pts[--i % VF_N] - disp);
                if (df < -1 || df > 1) continue;
                vf_done(i + 1, now);
                break;
            }
        }
    }
}
/* 1: the next picture (len bytes) waits */
static int vf_wait(uint32_t len, uint64_t now)
{
    unsigned np = g_vf.w - g_vf.r; uint64_t fl, lim = VF_KB;
    vf_poll(now);
    np = g_vf.w - g_vf.r; fl = g_vf.sent - g_vf.done;
    if (g_vf.off || !g_vf.pops || !np) return 0;
    if (now - g_vf.last_pop > VF_SLOW_US) lim = VF_FULL_KB;
    if ((np >= VF_PICS && now - g_vf.last_pop <= VF_SLOW_US) || fl + len > lim * 1024u) {
        if (now - g_vf.last_pop <= VF_STUCK_US) return 1;
        g_vf.off = 1; g_vf.offs++;
        lg("VFLOW off: nothing decoded or shown for %u ms with %u pictures / %u KB on the way",
           (unsigned)((now - g_vf.last_pop) / 1000u), np, (unsigned)(fl / 1024u));
    }
    return 0;
}
/* ---------------- ring reader ---------------- */
static ring_hdr *ring_open(void)
{
    int fd = shm_open(RING_NAME, O_RDWR | O_CREAT, 0666); void *m; ring_hdr *r;
    if (fd < 0) return 0;
    if (ftruncate(fd, (off_t)RING_BYTES)) { close(fd); return 0; }
    m = mmap(0, RING_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); close(fd);
    if (m == MAP_FAILED) return 0;
    r = m;
    if (r->magic != RING_MAGIC) { memset(r, 0, sizeof *r); r->size = RING_DATA; r->magic = RING_MAGIC; }
    return r;
}

/* PERF line (every STAT, ~5 s): host CPU busy (100 - idle thread of procnto, pid 1 tid 1),
 * our own CPU (cicaalive), DSP load from its debug lines (last/max in the window).
 * Reads only pid 1 and ourselves: never HmiMain (its watchdog resets the CIC). Off: perf.off */
static int perf_ns(const char *path, int tid, uint64_t *ns)
{
    int fd = open(path, O_RDONLY), rc = -1;
    if (fd < 0) return -1;
    if (tid) {
        procfs_status st; memset(&st, 0, sizeof st); st.tid = tid;
        if (devctl(fd, DCMD_PROC_TIDSTATUS, &st, sizeof st, 0) == EOK && st.tid == tid) { *ns = st.sutime; rc = 0; }
    } else {
        procfs_info in; memset(&in, 0, sizeof in);
        if (devctl(fd, DCMD_PROC_INFO, &in, sizeof in, 0) == EOK) { *ns = in.utime + in.stime; rc = 0; }
    }
    close(fd);
    return rc;
}
static void perf_log(void)
{
    static int off = -1; static uint64_t t0, idle0, self0; static int have;
    uint64_t t = now_us(), idle, self; int ok;
    if (off < 0) off = access(AAP_DIR "/perf.off", F_OK) == 0;
    if (off) return;
    ok = !perf_ns("/proc/1/as", 1, &idle) && !perf_ns("/proc/self/as", 0, &self);
    if (ok && have && t > t0) {
        uint64_t dt = (t - t0) * 1000u;   /* ns */
        unsigned busy = idle - idle0 >= dt ? 0 : (unsigned)(100u - (idle - idle0) * 100u / dt);
        unsigned ours = (unsigned)((self - self0) * 1000u / dt);   /* per mille */
        lg("PERF host cpu %u%% | cicaalive %u.%u%% | dsp %d%% (max %d%%, %lu lines)",
           busy, ours / 10u, ours % 10u, g_dsp_load, g_dsp_load_max, g_dsp_load_n);
    } else if (!ok && !have) lg("PERF host cpu not readable (errno %d)", errno);
    if (ok) { t0 = t; idle0 = idle; self0 = self; have = 1; }
    g_dsp_load_max = g_dsp_load; g_dsp_load_n = 0;
}

/* one DSP session with format g_fmt. 0 normal end, 1 error, 2 audio format refused (try next) */
/* A torn clock sample must not let one host PTS jump seconds into
   the future. Keep the last coherent DSP time within this session. */
typedef struct { uint32_t session, ref; unsigned valid, fallback; } pts_limit;
static uint32_t limit_video_pts(pts_limit *lim, uint32_t pts, uint32_t lead)
{
    uint32_t v[40], ceiling;
    if (lim->session != cpr.session) {
        lim->session = cpr.session;
        lim->valid = 0;
    }
    if (cpr_clock(v) == 0 && v[33] != 0xffffffffu) {
        lim->ref = (uint32_t)((uint64_t)v[33] * 1000u / 45u);
        lim->valid = 1;
    } else if (lim->valid) lim->fallback++;
    else return pts;
    ceiling = lim->ref + lead;
    if ((int32_t)(pts - ceiling) <= 0) return pts;
    g_pts_clamped++;
    return ceiling;
}

static int live_once(ring_hdr *r, uint32_t vlead)
{
    pts_limit limit = {0};
    uint32_t cfg_gen = 0, last_cfg_n = 0; uint8_t last_cfg[RING_CFGMAX]; int have_hdr = 0, waiting_idr = 1, rc = 0, prefilled = 0, dbg_low = 0, fc_skip = 0, cpr_prefix = 0;
    uint64_t last_idr_req = 0, last_stat = 0; unsigned long frames = 0, bytes = 0, skipped = 0;
    unsigned char *rbuf = (unsigned char *)(r + 1);
    pid_t parent = getppid();
    d.h = d.dbg = d.cmd = d.strm = 0; d.have_mem = 0;
    d.buf_back = d.started = d.stopped = d.errors = d.fatal = 0; d.mra = 0;
    d.start_sent = d.pending = d.stream_exhausted = d.ack_timeout = d.recovery = 0;
    g_vonly_idr_us = 0;
    g_vid_gap_us = 33333u; g_vid_last_us = 0; fc.have = 0; vf_reset(now_us());
    g_clk = 0;
    r->rpos = r->wpos; r->want_idr = 1;
    lg("=== DSP session video-only (c64avc + L1) ===");
    if (dsp_open() || dsp_start()) { lg("DSP init failed"); dsp_close(); return 1; }
    pkt_reset();
    while (!stop_requested() && !d.fatal) {
        uint32_t rp, wp; ring_rec h; uint64_t now;
        if (getppid() != parent) { lg("parent gone -> exit"); break; }
        rp = r->rpos; wp = r->wpos; now = now_us();
        /* 1.0.1: debug level 10 is only needed to see the clock start (~11 msgs/s cost
           DSP cycles). 1 s after the clock runs, drop it to 1 (events/errors still arrive
           as 0xe7 messages). Each new session re-opens the DSP at level 10.
           1.0.2: with logs ON (g_log open) the level stays at 10 for full diagnostics. */
        if (!g_log && g_clk && !dbg_low && now - g_clk_us > 1000000u) {
            unsigned char lvl[4] = {1, 0, 0, 0};
            dbg_low = 1; send_cmd("SetDbgLvl(low)", 0x82, lvl, 4);
        }
        /* 1.0.3 diagnostic "dbg100": level 100 shows the DSP's per-frame PTS math
           ("Property video 45k pts", "Vid Late ... ref,a,v"). It floods, so only for
           the first 8 s of the clock, then back to 10. */
        if (g_log && g_dbglvl > 10 && g_clk && !dbg_low && now - g_clk_us > 8000000u) {
            unsigned char lvl[4] = {10, 0, 0, 0};
            dbg_low = 1; send_cmd("SetDbgLvl(10)", 0x82, lvl, 4);
        }
        if (r->cfg_len && r->cfg_gen != cfg_gen) {          /* new SPS/PPS */
            uint8_t cfg[RING_CFGMAX]; uint32_t n = r->cfg_len, g = r->cfg_gen;
            if (n <= RING_CFGMAX) {
                memcpy(cfg, r->cfg, n); cfg_gen = g;
            }
            /* Car 2026-12-15: every key frame asked by LAG came with the same SPS/PPS; the header made the
               DSP set its decoder up again ("processProperty: Video FourCC") = the odd IDRs. Same avcC: keep
               the decoder, the IDR continues from the last picture (issue 45). */
            if (n <= RING_CFGMAX && have_hdr && n == last_cfg_n && !memcmp(cfg, last_cfg, n)) {
                lg("HEADER same avcC (gen %u): decoder kept", (unsigned)g);
            } else if (n <= RING_CFGMAX) {
                memcpy(last_cfg, cfg, n); last_cfg_n = n;
                if (send_header(cfg, n, r->width ? r->width : 800, r->height ? r->height : 480) || pkt_flush()) { rc = 1; break; }
                fc_first = (uint32_t)g_fc_sent; fc.have = 0; vf_reset(now_us());
                have_hdr = 1; waiting_idr = 1;
            }
        }
        if (now - last_stat > 5000000u) {
            last_stat = now;
            lg("STAT frames=%lu bytes=%lu skipped=%lu ring_in=%u ring_drop=%u dsp_err=%d",
               frames, bytes, skipped, (unsigned)r->frames_in, (unsigned)r->frames_drop, d.errors);
            perf_log();
            lg("PTS pulled back to the DSP clock: %lu pictures fallback=%u", g_pts_clamped, limit.fallback);
        }
        {   /* pacing for libcicaa's video ACKs: records taken off the ring minus pictures
               still queued in the DSP (libavc route); without a DSP count, records taken */
            int inf = cm_inflight(g_fc_sent);
            /* ring empty: everything put is taken -> resync the count (session start skips
               records with rpos = wpos, a corrupt record too; a drift would hold every ACK) */
            if (rp == wp) g_rec_taken = r->frames_in - r->frames_drop;
            r->frames_done = g_rec_taken - (uint32_t)(inf > 0 ? inf : 0);
        }
        if (rp == wp) {
            if (waiting_idr && now - last_idr_req > 3000000u) { r->want_idr = 1; last_idr_req = now; }
            usleep(2000); continue;
        }
        if (r->size - rp < sizeof h) { r->rpos = 0; continue; }
        memcpy(&h, rbuf + rp, sizeof h);
        if (h.kind == REC_WRAP) { r->rpos = 0; continue; }
        if (h.kind != REC_FRAME || h.len > r->size / 2 || h.len > r->size - rp - sizeof h) { lg("ring corrupt kind=%u len=%u; resync", (unsigned)h.kind, (unsigned)h.len); r->rpos = r->wpos; waiting_idr = 1; continue; }
        /* Discard stale references only when we can reach a fresh random access point. */
        if (have_hdr && !waiting_idr && frames && now > h.pts_us && now - h.pts_us > LAG_MAX_US) {
            uint32_t skip, at = ring_newest_idr(rbuf, r->size, rp, wp, &skip);
            if (at != (uint32_t)-1) {
                r->rpos = at; g_rec_taken += skip; g_lag_jumps++; g_lag_jump_pics += skip;
                if (g_lag_jumps <= 10 || !(g_lag_jumps % 50u))
                    lg("LAG picture %u ms old -> jump %u pictures to the queued IDR (jumps %lu, pictures %lu)",
                       (unsigned)((now - h.pts_us) / 1000u), (unsigned)skip, g_lag_jumps, g_lag_jump_pics);
                continue;
            }
            if (!h.idr && (!last_idr_req || now - last_idr_req >= CU_ASK_US)) {
                /* as the CarPlay port: ask for a key frame and keep feeding (no freeze); the jump above drops the
                   backlog once the IDR is queued */
                g_lag_drops++;
                r->want_idr = 1; last_idr_req = now;
                if (g_lag_drops <= 10 || !(g_lag_drops % 50u))
                    lg("LAG picture %u ms old -> key frame asked (%lu)", (unsigned)((now - h.pts_us) / 1000u), g_lag_drops);
            }
        }
        if (!have_hdr || (waiting_idr && !h.idr)) skipped++;
        else {
            uint32_t pts = (g_clk && h.pts_us > g_clk_us) ? (uint32_t)(h.pts_us - g_clk_us) + vlead : 0;
            pts = limit_video_pts(&limit, pts, vlead);
            if (frames == 0) { if (prop(121, 3, 0) || prop(9, 0, 0x8fa5) || prop(14, 0, 0)) { rc = 1; break; } }
            else if (g_vmode == 1 && g_clk) { if (prop(121, 3, 0)) { rc = 1; break; } }          /* free-run: no PTS */
            else if (prop(121, 3, 0) || prop(14, 0, g_vmode == 2 && g_clk ? 0xffffffffu : pts)) { rc = 1; break; }
            if (cm.ready && cpr.sei_n && !h.idr && now - cm_sei_us > 2000000u) {
                /* c64avc: the session SEI alone every 2 s (same session: no reset on the DSP), so a DSP that
                   restarted finds its mailbox again without waiting for an IDR */
                cm_sei_us = now;
                if (video_data(cm.sei, cpr.sei_n)) { rc = 1; break; }
            }
            if (cm.ready && cm.sei_n && h.idr) {   /* session SEI + SPS + PPS in the IDR's buffer (sent below) */
                cm_sei_us = now;
                cpr_prefix = 1;
            }
            if (g_flowctl && frames) {     /* vflow/vpics as the CarPlay port: wait, never drop */
                uint64_t w0 = now_us();
                while (vf_wait(h.len, now_us()) && !stop_requested() && !d.fatal) usleep(2000);
                {
                    uint64_t wu = now_us() - w0;
                    if (wu > 2000u) { g_fc_waits++; if (wu > g_vf.hold_max) g_vf.hold_max = wu; }
                    if (g_fc_waits && g_fc_waits % 500u == 1u && wu > 2000u)
                        lg("VFLOW waits %lu, longest %u ms, off %lu", g_fc_waits, (unsigned)(g_vf.hold_max / 1000u), g_vf.offs);
                }
            }
            if (cpr_prefix) {
                cpr_prefix = 0;
                if (video_data2(cm.sei, cm.sei_n, rbuf + rp + sizeof h, h.len) || pkt_flush()) { rc = 1; break; }
            } else {
                if (video_data(rbuf + rp + sizeof h, h.len) || pkt_flush()) { rc = 1; break; }
            }
            g_fc_sent++;
            vf_sent(frames ? pts : 0, h.len, now_us());
            cpr.rx_us[cpr.sent & 63u] = h.pts_us;
            cpr.sent_us[cpr.sent & 63u] = now_us();
            ++cpr.sent;
            if (waiting_idr) lg("FIRST IDR sent len=%u", (unsigned)h.len);
            if (g_vonly && !g_vonly_idr_us) {
                g_vonly_idr_us = now_us();
                lg("VONLY first picture sent: no audio track, waiting up to %u ms for the DSP clock", VONLY_WAIT_US / 1000u);
            }
            if (g_vonly && !g_clk && ck.started && !prefilled) {   /* clock block says it runs */
                uint64_t hn = now_us(), dus;
                if (ck_dsp_us(hn, &dus)) {
                    g_clk_us = hn - dus; g_clk = 1;
                    lg("VONLY DSP clock started %u ms after the first IDR (%lu pictures): no audio sent",
                       (unsigned)((hn - g_vonly_idr_us) / 1000u), frames + 1);
                }
            }
            if (!g_clk && !prefilled && g_vonly && now_us() - g_vonly_idr_us < VONLY_WAIT_US) {
                /* video only: wait briefly for clkpub snapshot */
            } else if (!g_clk && !prefilled) {
                /* c64avc + L1 shows every picture as soon as it is decoded: no silent audio track needed. */
                prefilled = 1; g_clk_us = now_us(); g_clk = 1;
                lg("VONLY no DSP clock after %u ms: c64avc route, free-running without audio track",
                   (unsigned)((g_clk_us - g_vonly_idr_us) / 1000u));
            }
            waiting_idr = 0; frames++; bytes += h.len;
            {
                uint64_t stamp = now_us(), gap = stamp - g_vid_last_us;
                if (g_vid_last_us && gap >= 16000u && gap <= 50000u)
                    g_vid_gap_us = (3u * g_vid_gap_us + gap) / 4u;
                g_vid_last_us = stamp;
            }
            if (fc_skip) { fc_skip = 0; waiting_idr = 1; }   /* flow control catch-up: P frames skipped until the IDR */
        }
        __asm__ __volatile__("" ::: "memory");
        r->rpos = (rp + (uint32_t)((sizeof h + h.len + 3) & ~3u)) % r->size;
        g_rec_taken++;
    }
    lg("LIVE end stop=%d fatal=%d frames=%lu bytes=%lu skipped=%lu rc=%d", stop_requested(), d.fatal, frames, bytes, skipped, rc);
    dsp_close();
    return rc;
}

/* live_once until stopped: a fatal DSP error (see on_cmd) starts a new DSP session
 * instead of ending cicaalive, so the picture comes back by itself. */
static int live_session(ring_hdr *r, uint32_t vlead)
{
    for (;;) {
        int rc = live_once(r, vlead);
        if (d.recovery) {
            if (stop_requested()) return 0;
            if (d.recovery < 0) return 3;
            lg("DM642 rebooted: reopen once and request IDR");
            continue;
        }
        if (d.reboot_used && rc) return stop_requested() ? 0 : 3;
        if (d.stream_exhausted) {
            lg("DSP stream 0x20 rc=29 after 20 attempts; skip AAC retries");
            return 3;
        }
        if (d.pending && stop_requested()) return 0;
        if (!d.fatal || stop_requested()) return rc;
        lg("DSP error -> new DSP session");
    }
}

static int live(int secs_unused)
{
    ring_hdr *r; int rc = 1; uint32_t vlead = AAP_VLEAD_MS * 1000u;
    (void)secs_unused;
    /* vlead_ms.txt: a number (50..2000 ms), or EXPERIMENTAL "nopts" / "pts-1";
     * optional 2nd word "dbg100" (diagnostic, logs ON only matters). */
    { FILE *fp = fopen(AAP_VLEAD_TXT, "r"); char w[16]; unsigned v;
      if (fp) {
          if (fscanf(fp, "%15s", w) == 1) {
              char w2[16];
              if (!strcmp(w, "pts")) g_vmode = 0;
              else if (!strcmp(w, "nopts")) g_vmode = 1;
              else if (!strcmp(w, "pts-1")) g_vmode = 2;
              else if (sscanf(w, "%u", &v) == 1 && v >= 20 && v <= 2000) { vlead = (uint32_t)v * 1000u; lg("vlead_ms.txt: %u ms", v); }
              while (fscanf(fp, "%15s", w2) == 1) {          /* optional words, any order */
                  if (!strcmp(w2, "dbg100")) g_dbglvl = 100;
                  else if (!strcmp(w2, "flowctl")) g_flowctl = 1;
                  else if (!strcmp(w2, "vonly")) g_vonly = 1;
              }
              if (!strcmp(w, "flowctl")) g_flowctl = 1;
              if (!strcmp(w, "vonly")) g_vonly = 1;
          }
          fclose(fp);
      } }
    /* C13 DSP 3.40: "StartRefClk: avSync:Clk Start ..." is printed at level 60 and
     * "Video first PTS" at 30 (E9x 4.05: all at 10). */
    if (g_dsp_c13 && g_dbglvl < 60) g_dbglvl = 60;
    lg("video lead %u ms dsp_dbg=%u mode=%s%s%s", (unsigned)(vlead / 1000), g_dbglvl, g_vmode == 1 ? "nopts" : g_vmode == 2 ? "pts-1" : "pts",
       g_flowctl ? " +flowctl" : "", g_vonly ? " +vonly" : "");
    r = ring_open(); if (!r) { lg("ring open failed errno=%d", errno); return 1; }
    r->reader_pid = (uint32_t)getpid();
    g_ring = r;
    lg("RING attached size=%u cfg_len=%u frames_in=%u drop=%u %ux%u", (unsigned)r->size, (unsigned)r->cfg_len,
       (unsigned)r->frames_in, (unsigned)r->frames_drop, (unsigned)r->width, (unsigned)r->height);
    if (!stop_requested()) {
        int k;
        rc = live_session(r, vlead);
        for (k = 0; k < 3 && rc == 1 && !stop_requested(); k++) {
            lg("DSP init retry %d", k + 1);
            sleep(1);
            if (!stop_requested()) rc = live_session(r, vlead);
        }
    }
    r->reader_pid = 0;
    return rc;
}

