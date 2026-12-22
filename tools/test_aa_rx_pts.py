"""Run production AAP reader and video PTS limiter with mock transport/TLS/DSP."""
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"


def section(file, start, end):
    text = (src / file).read_text(encoding="utf-8")
    i = text.index(start)
    return text[i:text.index(end, i)]


core = "libcicaa/aa_core.c"
code = r"""
#include <stdio.h>
#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>
typedef struct { void *ctx; int (*recv)(void *, unsigned char *, int, int); } aa_transport_t;
typedef void (*aa_log_fn)(const char *, ...);
typedef int mbedtls_ssl_context;
#define MBEDTLS_ERR_SSL_WANT_READ -1
""" + section(core, "enum { CH_CONTROL", "static aa_t g_aa;") + r"""
static int g_aa_stale_frames;
static unsigned long long tick;
static unsigned long long mono_us(void) { return tick; }
static int partial(void *ctx, unsigned char *b, int n, int ms) {
    assert(ms == (tick == 0 ? 5 : 2));
    tick += 3100;
    *b=0;
    return 1;
}
static void quiet(const char *fmt, ...) {}
""" + section(core, "static int bio_recv(", "/* ---------------- frame I/O") + r"""
static aa_t a;
static int mbedtls_ssl_read(int *ssl, unsigned char *p, size_t cap) {
    return bio_recv(&a,p,cap>1024?1024:cap);
}
static void mbedtls_strerror(int r, char *s, size_t n) { *s=0; }
enum { AA_TLS_RX_FALLBACK = 1, AA_TLS_RX_OVERFLOW = -1, AA_TLS_RX_BAD_MAC = -2 };
static int aa_tls_rx_direct(int *ssl, const unsigned char *in, size_t n, unsigned char *out,
                            size_t cap, size_t *outn, size_t *used) { *outn=*used=0; return AA_TLS_RX_FALLBACK; }
static unsigned char ring[600000]; static int ring_on;
static unsigned char *av_native_reserve(size_t cap) { return ring_on && cap <= 500000 ? ring + 64 : NULL; }
static void av_native_release(void) {}
""" + section(core, "#define VRING_LEAD", "static int verify_any") + r"""
static struct { volatile uint32_t *mbx; uint32_t session; } cpr;
static unsigned long g_pts_clamped;
""" + section("cicaalive/cpr.inc", "static int cpr_clock(", "/* pictures the DSP skipped") + section(
    "cicaalive/live.inc", "typedef struct { uint32_t session, ref;", "static int live_once("
) + r"""
static void frame(int ch, int fl, size_t n, unsigned char value) {
    size_t hdr=(fl&3)==F_FIRST ? 8:4;
    unsigned char *p=a.rx+a.rxr+a.rxn;
    assert(n<=65535 && a.rxr+a.rxn+hdr+n<=RXCAP);
    p[0]=ch; p[1]=fl; p[2]=n>>8; p[3]=n;
    if(hdr==8) { p[4]=0; p[5]=0; p[6]=0xc0; p[7]=0; }   /* total 49152 */
    memset(p+hdr,value,n); a.rxn+=hdr+n;
}
int main(void) {
    int ssl=1, i;
    uint32_t mb[80]={0}, *k=mb+40;
    pts_limit lim={0};
    aa_transport_t transport={0,partial};
    a.lg=quiet;
    a.t=&transport;
    assert(read_msg(&a,5)==0 && a.rxn==2 && tick==6200);
    a.rxn=0;
    frame(3,9,10,'s');
    assert(read_msg(&a,0)==0 && g_aa_stale_frames==1 && !a.pending);
    a.ssl=&ssl;
    frame(3,9,16000,'L'); frame(3,8,16000,'M'); frame(3,10,16000,'N');
    assert(read_msg(&a,5)==2 && !a.tin_view && a.pending==1);
    assert(read_msg(&a,5)==2 && !a.tin_view && a.pending==1);
    assert(read_msg(&a,5)==1 && !a.tin_view && !a.pending && a.msgn==48000);
    for(i=0;i<48000;i++) assert(a.msg[i]=='L'+i/16000);
    tin_push(&a,(const unsigned char *)"xy",2);
    frame(4,11,3,'z');
    assert(read_msg(&a,5)==1 && a.msgn==5 && !memcmp(a.msg,"xyzzz",5));
    frame(3,9,16000,'A');
    assert(read_msg(&a,0)==0);
    frame(4,11,4096,'P');
    frame(5,9,60,'S');
    frame(3,8,16000,'B');
    frame(0,11,2,'Q');
    frame(5,10,50,'T');
    frame(3,10,1825,'C');
    assert(read_msg(&a,0)==1 && a.msg_ch==4 && a.msgn==4096);
    for(i=0;i<4096;i++) assert(a.msg[i]=='P');
    assert(read_msg(&a,0)==1 && a.msg_ch==0 && a.msgn==2 && a.msg[0]=='Q');
    assert(read_msg(&a,0)==1 && a.msg_ch==5 && a.msgn==110 && a.msg[59]=='S' && a.msg[60]=='T');
    assert(read_msg(&a,0)==1 && a.msg_ch==3 && a.msgn==33825 && !a.pending);
    for(i=0;i<33825;i++) assert(a.msg[i]==(i<16000?'A':i<32000?'B':'C'));
    assert(a.interleaved>0);
    frame(3,10,1,'X');
    assert(read_msg(&a,0)==-2); a.rxn=0; /* fatal frame remains unconsumed */
    for(i=0;i<2;i++) {
        int j;
        for(j=0;j<8;j++) {
            frame(3,j?8:9,32768,1);
            assert(read_msg(&a,0)==0);
        }
        frame(3,10,i,1);
        assert(read_msg(&a,0)==(i?-2:1));
    }
    /* Video assembled in the shared ring: base 10 bytes before the reservation. */
    a.rxn=0; ring_on=1; a.vfd=a.cfd=-1;
    frame(3,9,16000,'R'); frame(3,8,16000,'S'); frame(3,10,100,'T');
    assert(read_msg(&a,0)==1 && a.msg==ring+54 && a.msgn==32100 && !a.vring && !a.pending);
    for(i=0;i<32100;i++) assert(a.msg[i]==(i<16000?'R':i<32000?'S':'T'));
    /* A video single while a ring fragment is open: the fragment moves to owned storage. */
    frame(3,9,16000,'U');
    assert(read_msg(&a,0)==0 && a.vring==ring+54);
    frame(3,11,5,'V');
    assert(read_msg(&a,0)==1 && a.msg==a.single && a.msgn==5 && a.msg[4]=='V' && !a.vring);
    frame(3,10,10,'W');
    assert(read_msg(&a,0)==1 && a.msg==a.frag[3].data && a.msgn==16010 && a.msg[15999]=='U' && a.msg[16000]=='W');
    /* A video single on its own goes to the ring too. */
    frame(3,11,7,'Z');
    assert(read_msg(&a,0)==1 && a.msg==ring+54 && a.msgn==7 && a.msg[6]=='Z' && !a.vring);
    ring_on=0;
    for(i=0;i<256;i++) free(a.frag[i].data);
    cpr.mbx=mb; cpr.session=k[14]=1; k[0]=0x44435043; k[1]=2; k[5]=1080000;
    assert(limit_video_pts(&lim,30000000,40000)==24040000);
    k[1]=3; k[5]=0xffffffffu;
    assert(limit_video_pts(&lim,30040000,40000)==24040000 && lim.fallback==1);
    k[1]=4; k[5]=1083600;
    assert(limit_video_pts(&lim,30080000,40000)==24120000);
    assert(limit_video_pts(&lim,20000000,40000)==20000000);
    cpr.session++;
    assert(limit_video_pts(&lim,30120000,40000)==30120000);
    puts("PASS interleaving, timeouts, stale/orphan frames, bounds, ring assembly, clock fallback and reset");
}
"""

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "check.exe"
        subprocess.run(["gcc", "-std=c99", "-Wall", "-Werror", "-x", "c", "-", "-o", exe],
                       input=code.encode(), check=True)
        subprocess.run([exe], check=True)
