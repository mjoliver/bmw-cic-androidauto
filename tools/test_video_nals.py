"""Compare start codes and test the production AVC ring across its cached NAL limit."""
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / 'src/libcicaa'
code = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define CICAA_HOST_TEST
#include "aa_video.c"
#include "aa_video_native.c"
static size_t ref(const unsigned char *p,size_t n,size_t i,size_t *prefix) {
 for(;i+2<n;i++) if(p[i]==0 && p[i+1]==0) {
  if(p[i+2]==1) {*prefix=3;return i;}
  if(i+3<n && p[i+2]==0 && p[i+3]==1) {*prefix=4;return i;}
 }
 *prefix=0;return n;
}
int main(void) {
 static unsigned char data[262144];
 unsigned char cfg[]={0,0,0,1,0x67,66,2,31,0,0,1,0x68,1};
 ring_hdr *r=calloc(1,RING_BYTES);
 unsigned char *base=(unsigned char *)(r+1);
 assert(r); n.r=r; r->size=RING_DATA;r->reader_pid=1;
 ring_rec pkt;
 for (int m=0;m<65536;m++) {
  for(int i=0;i<8;i++) data[i]=(m>>(2*i))&3;
  for(int i=0;i<8;i++) {
   size_t a,b; assert(startcode(data,8,i,&a)==ref(data,8,i,&b) && a==b);
  }
 }
 assert(!av_open(NULL,1280,720));
 assert(!av_push(1,cfg,sizeof cfg) && r->cfg_gen==1 && r->cfg_len==17);
 for(int count=1;count<=65;count++) {
  unsigned n=8;
  memset(data,0,8);
  for(int j=0;j<count;j++){
   if(j==3) {memcpy(data+n,cfg,sizeof cfg); n+=sizeof cfg;}
   if(j%2) data[n++]=0;
   data[n++]=0;data[n++]=0;data[n++]=1;
   data[n++]=j?0x41:0x65;
   memset(data+n,0x51,1023);n+=1023;
  }
  assert(!av_push(0,data,n) && av_native_backlog()==1);
  if(r->wpos<r->rpos) {uint32_t m;memcpy(&m,base+r->rpos,4);assert(m==REC_WRAP);r->rpos=0;}
  memcpy(&pkt,base+r->rpos,sizeof pkt);
  assert(pkt.kind==REC_FRAME && pkt.idr && pkt.len==1028u*count);
  for(int j=0;j<count;j++){
   unsigned char *p=base+r->rpos+sizeof pkt+j*1028;
   assert(!p[0] && !p[1] && p[2]==4 && !p[3] && p[4]==(j?0x41:0x65));
   for(int k=5;k<1028;k++) assert(p[k]==0x51);
  }
  r->rpos=r->wpos;r->frames_done++;
 }
 data[11]=0x81;
 assert(av_push(0,data,16)==-2 && r->wpos==r->rpos);
 r->wpos=0;r->rpos=32;
 assert(!av_native_begin(8,1,1) && !r->wpos && r->frames_drop==1);
 r->rpos=36;
 assert(!av_native_begin(8,0,1));
 unsigned char *dst=av_native_begin(8,1,123);
 assert(dst && !r->wpos && !av_native_backlog());
 memset(dst,99,8);av_native_commit();
 assert(r->wpos==32 && av_native_backlog()==1);
 memcpy(&pkt,base,sizeof pkt);assert(pkt.pts_us==123 && dst[7]==99);
 r->reader_pid=0;
 assert(!av_native_begin(8,1,1) && av_native_backlog()==-1);
 r->reader_pid=1;r->rpos=32;
 assert(!av_native_begin(8,0,1));
 r->wpos=r->size-32;r->rpos=64;
 assert(av_native_begin(8,1,1));av_native_commit();assert(!r->wpos);
 /* In place: an IDR message (ts + SPS + PPS + IDR + P slice, 4-byte start codes)
    assembled at the reservation becomes the record payload without a copy. */
 {
  static const unsigned char sps[]={0x67,66,2,31},pps[]={0x68,1};
  unsigned char *res,*p; size_t m=0,k; unsigned char msg[64];
  n.live=1;r->wpos=r->rpos=0;r->frames_in=r->frames_drop=r->frames_done=0;
  memset(msg,0,8);m=8;
  msg[m++]=0;msg[m++]=0;msg[m++]=0;msg[m++]=1;memcpy(msg+m,sps,4);m+=4;
  msg[m++]=0;msg[m++]=0;msg[m++]=0;msg[m++]=1;memcpy(msg+m,pps,2);m+=2;
  msg[m++]=0;msg[m++]=0;msg[m++]=0;msg[m++]=1;msg[m++]=0x65;msg[m++]=0x88;msg[m++]=0x84;
  msg[m++]=0;msg[m++]=0;msg[m++]=0;msg[m++]=1;msg[m++]=0x41;msg[m++]=0x9a;
  res=av_native_reserve(4096);assert(res && res==base+sizeof(ring_rec));
  memcpy(res-8,msg,m);
  av_mv_inplace=av_mv_copied=av_mv_staged=0;
  assert(!av_push(0,res-8,m) && av_native_backlog()==1);
  assert(av_mv_inplace==m-8 && !av_mv_copied && !av_mv_staged);
  memcpy(&pkt,base,sizeof pkt);assert(pkt.kind==REC_FRAME && pkt.idr && pkt.len==m-8);
  p=base+sizeof pkt;
  /* SPS -> filler of the same size, PPS -> filler, IDR + P with lengths */
  assert(!p[0]&&!p[1]&&!p[2]&&p[3]==4 && p[4]==12 && p[5]==0xff && p[6]==0xff && p[7]==0x80);
  assert(!p[8]&&!p[9]&&!p[10]&&p[11]==2 && p[12]==12 && p[13]==0x80);
  assert(!p[14]&&!p[15]&&!p[16]&&p[17]==3 && p[18]==0x65 && p[20]==0x84);
  assert(!p[21]&&!p[22]&&!p[23]&&p[24]==2 && p[25]==0x41);
  r->rpos=r->wpos;r->frames_done++;
  /* 3-byte start code: staged, then the normal copy path (same output as av_push). */
  k=8;memset(msg,0,8);msg[k++]=0;msg[k++]=0;msg[k++]=1;msg[k++]=0x41;msg[k++]=0x9b;
  res=av_native_reserve(4096);assert(res);
  memcpy(res-8,msg,k);
  assert(!av_push(0,res-8,k) && av_mv_staged==k-8 && av_mv_copied==6);
  memcpy(&pkt,base+r->rpos,sizeof pkt);assert(pkt.len==6);
  p=base+r->rpos+sizeof pkt;assert(!p[0]&&!p[1]&&!p[2]&&p[3]==2&&p[4]==0x41&&p[5]==0x9b);
  r->rpos=r->wpos;r->frames_done++;
  /* A copy-path record while a reservation is open takes its space; the
     reservation is gone and av_push no longer treats that memory as its own. */
  res=av_native_reserve(4096);assert(res);
  assert(av_native_begin(4,1,1));av_native_commit();
  assert(!av_native_reserved(res,10));
  r->rpos=r->wpos;r->frames_done++;
  /* P frame while the ring waits for an IDR: dropped as with av_native_begin. */
  k=8;memset(msg,0,8);msg[k++]=0;msg[k++]=0;msg[k++]=0;msg[k++]=1;msg[k++]=0x41;msg[k++]=0x9c;
  n.need_idr=1;res=av_native_reserve(4096);memcpy(res-8,msg,k);
  { uint32_t d0=r->frames_drop,w0=r->wpos; assert(!av_push(0,res-8,k) && r->frames_drop==d0+1 && r->wpos==w0); }
  assert(!av_native_reserved(res,1));
 }
 av_close();free(r);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe=Path(tmp)/'video.exe'
    subprocess.run(['gcc','-O2','-pthread','-static','-I',src,'-x','c','-','-o',exe],cwd=tmp,input=code.encode(),check=True)
    subprocess.run([exe],check=True)
print("PASS 524288 start-code comparisons and 1..65 NALs including SPS/PPS and IDR")
