#define _POSIX_C_SOURCE 200809L
#include "ndr_offline_preflight.h"
#include <assert.h>
#include <stdio.h>
#include <fcntl.h>
static void put(uint8_t*p,uint32_t v,bool le){for(unsigned i=0;i<4;i++)p[le?i:3-i]=(uint8_t)(v>>(8*i));}
static void writecap(FILE*f,bool le,bool nano){
 uint8_t h[24]={0};put(h,nano?0xa1b23c4du:0xa1b2c3d4u,le);h[le?4:5]=2;h[le?6:7]=4;put(h+16,65535,le);put(h+20,1,le);assert(fwrite(h,1,24,f)==24);
 const uint32_t sec[]={30,21,20,19,15,14,31};uint8_t frame[60]={0};
 for(unsigned i=0;i<7;i++){put(h,sec[i],le);put(h+4,0,le);put(h+8,60,le);put(h+12,60,le);frame[0]=(uint8_t)i;assert(fwrite(h,1,16,f)==16&&fwrite(frame,1,60,f)==60);}
 assert(!fflush(f));
}
int main(int argc,char**argv){assert(argc==2);uint64_t windows[]={10*HFX_WM_SECOND,15*HFX_WM_SECOND};HfxWmEntry entries[32];HfxWmHold hold[16];HfxWmScan scan;
 int fd=open(argv[1],O_RDONLY);assert(fd>=0);assert(hfx_pf_pcap(fd,0,windows,entries,32,hold,16,&scan));assert(scan.records==10&&scan.normal==10&&!scan.held&&scan.bytes==539&&scan.dlt==1);assert(!close(fd));
 for(unsigned k=0;k<4;k++){FILE*f=tmpfile();assert(f);writecap(f,k&1,k&2);fd=fileno(f);assert(hfx_pf_pcap(fd,k,windows,entries,32,hold,16,&scan));assert(scan.records==7&&scan.normal==4&&scan.held==3&&scan.bytes==420);
  assert(entries[0].ordinal==1&&entries[1].ordinal==2&&entries[2].ordinal==3&&entries[3].ordinal==7);
  assert(hold[0].late_mask==1&&hold[1].late_mask==1&&hold[2].late_mask==3);
  for(unsigned i=0;i<4;i++){uint8_t b;assert(hfx_pf_read(fd,&b,1,entries[i].offset)&&b==entries[i].ordinal-1);}
  for(unsigned i=0;i<3;i++){uint8_t b;assert(hfx_pf_read(fd,&b,1,hold[i].entry.offset)&&b==hold[i].entry.ordinal-1);}
  qsort(entries,4,sizeof entries[0],hfx_wm_entry_cmp);assert(entries[0].ordinal==3&&entries[1].ordinal==2&&entries[2].ordinal==1&&entries[3].ordinal==7);
  assert(!hfx_pf_pcap(fd,k,windows,entries,3,hold,16,&scan)&&!scan.records);assert(!hfx_pf_pcap(fd,k,windows,entries,32,hold,2,&scan)&&!scan.records);
  struct stat st;assert(!fstat(fd,&st));assert(!ftruncate(fd,st.st_size-1));assert(!hfx_pf_pcap(fd,k,windows,entries,32,hold,16,&scan)&&!scan.records);assert(!fclose(f));
 }
 puts("PASS original PCAP, 4 byte-order/time-unit variants, bounded reorder, late references, capacity and truncation refusal");return 0;}
