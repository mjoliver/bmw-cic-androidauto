/* The session packs validated NALs directly in the single-producer ring.
 * Only commit publishes them to cicaalive. Never wait for the reader. */
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <fcntl.h>
#include <time.h>
#ifndef CICAA_HOST_TEST
#include <sys/mman.h>
#endif
#include "aa_video.h"
#include "aa_ring.h"
#include <unistd.h>
static struct {
    uint32_t next_wpos; int live; aa_log_fn log; ring_hdr *r; int need_idr;
    unsigned long logged_drop;
    /* In-place reservation: payload space at res_w, header written on commit. */
    uint32_t res_w, res_cap; unsigned char *res; uint32_t res_wrap_at; int res_wrap;
} n;
static uint64_t now_us(void)
{
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000u+(uint64_t)t.tv_nsec/1000u;
}
void av_native_config(const unsigned char *data,size_t size)
{
    ring_hdr *r=n.r;
    memcpy(r->cfg,data,size);
    r->cfg_len=(uint32_t)size;
    __asm__ __volatile__("" ::: "memory");
    r->cfg_gen++;
    n.need_idr=1;
    if(n.log)n.log("V47 ring: avcC %u bytes gen=%u",(unsigned)size,(unsigned)r->cfg_gen);
}
/* av_push holds the producer lock through commit. Keep a four-byte gap
 * so that empty and full cannot have the same indices. */
/* Where a record of need bytes fits, or -1. *wrap: a REC_WRAP marker goes at the old wpos. */
static int place(uint32_t need,uint32_t *at,int *wrap)
{
    ring_hdr *r=n.r;
    uint32_t w=r->wpos, rd=r->rpos;
    *wrap=0;
    if(need>r->size/2) return -1;
    if(w>=rd) {
        if(need+(rd==0?4u:0u)>r->size-w) {
            if(need+4>rd) return -1;
            *wrap=1;w=0;
        }
    } else if(need+4>rd-w) return -1;
    *at=w;
    return 0;
}
static void drop(void)
{
    ring_hdr *r=n.r;
    r->frames_drop++;r->frames_in++;n.need_idr=1;
    if(r->reader_pid && r->frames_drop-n.logged_drop>=30 && n.log){
        n.logged_drop=r->frames_drop;
        n.log("V47 ring: drops=%u",(unsigned)r->frames_drop);
    }
}
static unsigned char *put_header(uint32_t w,int wrap,size_t size,int idr,uint64_t received_us)
{
    ring_hdr *r=n.r;
    ring_rec h;
    uint32_t need=(uint32_t)((sizeof h+size+3)&~3u);
    unsigned char *data=(unsigned char *)(r+1);
    if(wrap){uint32_t m=REC_WRAP;memcpy(data+r->wpos,&m,4);}
    memset(&h,0,sizeof h);h.kind=REC_FRAME;h.len=(uint32_t)size;h.idr=idr;
    h.pts_us=received_us ? received_us : now_us();
    memcpy(data+w,&h,sizeof h);
    n.next_wpos=w+need==r->size ? 0 : w+need;
    return data+w+sizeof h;
}
unsigned char *av_native_begin(size_t size,int idr,uint64_t received_us)
{
    ring_hdr *r=n.r;
    uint32_t w; int wrap;
    n.res=NULL;      /* a copy-path record takes the space of any reservation */
    if((n.need_idr && !idr) || !r->reader_pid ||
       place((uint32_t)((sizeof(ring_rec)+size+3)&~3u),&w,&wrap)) { drop(); return NULL; }
    return put_header(w,wrap,size,idr,received_us);
}
/* Space for a record of at most cap payload bytes, written in place by the
 * caller before av_native_commit_at(). Nothing is published or counted. */
unsigned char *av_native_reserve(size_t cap)
{
    ring_hdr *r=n.r;
    uint32_t w; int wrap;
    n.res=NULL;
    if(!r || !n.live || !r->reader_pid || cap>r->size/2 ||
       place((uint32_t)((sizeof(ring_rec)+cap+3)&~3u),&w,&wrap)) return NULL;
    n.res_w=w; n.res_wrap=wrap; n.res_cap=(uint32_t)cap;
    n.res=(unsigned char *)(r+1)+w+sizeof(ring_rec);
    return n.res;
}
/* 2: p..p+size is the live reservation's payload from its first byte;
 * 1: it overlaps the reservation (its header space included) otherwise; 0: not at all. */
int av_native_reserved(const unsigned char *p,size_t size)
{
    if(!n.res || p+size<=n.res-sizeof(ring_rec) || p>=n.res+n.res_cap) return 0;
    return p==n.res && size<=n.res_cap ? 2 : 1;
}
void av_native_release(void) { n.res=NULL; }
/* Publish the reserved payload (it starts at the reservation) under the same
 * rules as av_native_begin: 0 published, -1 dropped. */
int av_native_commit_at(size_t size,int idr,uint64_t received_us)
{
    ring_hdr *r=n.r;
    if(!n.res || size>n.res_cap) return -1;
    n.res=NULL;
    if((n.need_idr && !idr) || !r->reader_pid) { drop(); return -1; }
    (void)put_header(n.res_w,n.res_wrap,size,idr,received_us);
    av_native_commit();
    return 0;
}
void av_native_commit(void)
{
    __asm__ __volatile__("" ::: "memory");
    n.r->wpos=n.next_wpos;
    n.r->frames_in++;
    n.need_idr=0;
}
#ifndef CICAA_HOST_TEST
int av_native_start(aa_log_fn log,unsigned w,unsigned h)
{
    int fd; void *m;
    if(n.live) return -1;
    n.log=log;
    if(!n.r) {
        fd=shm_open(RING_NAME,O_RDWR|O_CREAT,0666);
        if(fd<0){log("V47 ring shm_open failed");return -1;}
        if(ftruncate(fd,(long)RING_BYTES)){log("V47 ring ftruncate failed");close(fd);return -1;}
        m=mmap(0,RING_BYTES,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);close(fd);
        if(m==MAP_FAILED){log("V47 ring mmap failed");return -1;}
        n.r=m;
        if(n.r->magic!=RING_MAGIC){memset(n.r,0,sizeof *n.r);n.r->size=RING_DATA;n.r->magic=RING_MAGIC;}
    }
    n.r->width=w;n.r->height=h;n.r->cfg_len=0;n.need_idr=1;n.logged_drop=0;
    n.live=1;
    log("V47 LIVE1 ring %s %ux%u ready (reader pid=%u)",RING_NAME,w,h,(unsigned)n.r->reader_pid);
    return 0;
}
int av_native_stop(void)
{
    if(!n.live) return 0;
    n.live=0;
    if(n.r){n.r->cfg_len=0;n.r->cfg_gen++;}
    return 0;
}
#endif
/* AA video pacing: pictures received but not yet decoded by the DSP.
   -1 = no reader (ack at once). */
int av_native_backlog(void)
{
    if(!n.r || !n.r->reader_pid) return -1;
    return (int)(n.r->frames_in - n.r->frames_drop - n.r->frames_done);
}
/* aa_core asks: should we poke the phone for a new IDR (reader attached late)? */
int av_native_want_idr(void)
{
    if(!n.r || !n.r->want_idr) return 0;
    n.r->want_idr=0;return 1;
}
