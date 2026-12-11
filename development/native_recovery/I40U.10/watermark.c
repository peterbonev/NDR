#include "ndr_offline_watermark.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 const uint64_t W[2]={10*HFX_WM_SECOND,15*HFX_WM_SECOND};
 HfxWmEntry e[]={ {1*HFX_WM_SECOND,1,24,0,50,50}, {6*HFX_WM_SECOND,1,24,1,50,50}, {11*HFX_WM_SECOND,2,90,0,50,50}, {16*HFX_WM_SECOND,2,90,1,50,50}, {21*HFX_WM_SECOND,3,156,0,50,50}, {21*HFX_WM_SECOND,3,156,1,50,50} };
 uint64_t a[]={1,3,5},b[]={2,4,6};const uint64_t*rank[]={a,b,NULL};size_t count[]={3,3,0};HfxWm w={0};
 assert(hfx_wm_init(&w,e,6,3,rank,count,W));assert(hfx_wm_head(&w,2)==HFX_WM_EOF);assert(!hfx_wm_turn(&w,1,2));assert(!hfx_wm_published(&w,1,2));assert(!hfx_wm_pressure(&w,1,2));
 assert(hfx_wm_published(&w,0,1));assert(hfx_wm_view(&w).frontier==2);assert(hfx_wm_published(&w,1,2));
 HfxWmView v=hfx_wm_view(&w);assert(v.frontier==3&&v.cutoff[0]==HFX_WM_SECOND&&v.valid[0]&&!v.valid[1]);
 assert(hfx_wm_eligible(v,0,1,e[0].event_ns)&&!hfx_wm_eligible(v,1,1,e[0].event_ns));
 assert(!hfx_wm_eligible(v,0,2,e[1].event_ns));assert(hfx_wm_pressure(&w,0,3));v=hfx_wm_view(&w);
 assert(hfx_wm_eligible(v,1,2,e[1].event_ns)&&!hfx_wm_eligible(v,0,3,e[2].event_ns));
 assert(hfx_wm_published(&w,0,3));v=hfx_wm_view(&w);assert(!v.pressure&&v.frontier==4);
 assert(hfx_wm_eligible(v,0,2,e[1].event_ns)&&hfx_wm_eligible(v,1,1,e[0].event_ns)&&!hfx_wm_eligible(v,1,2,e[1].event_ns));
 assert(hfx_wm_published(&w,1,4));assert(hfx_wm_published(&w,0,5));v=hfx_wm_view(&w);assert(hfx_wm_head(&w,0)==HFX_WM_EOF&&!v.done&&v.frontier==6);assert(!hfx_wm_eligible(v,0,5,e[4].event_ns));
 assert(hfx_wm_pressure(&w,1,6));v=hfx_wm_view(&w);assert(hfx_wm_eligible(v,1,5,e[4].event_ns)&&!hfx_wm_eligible(v,1,6,e[5].event_ns));
 assert(hfx_wm_published(&w,1,6));v=hfx_wm_view(&w);assert(v.done&&hfx_wm_eligible(v,1,6,e[5].event_ns));assert(!hfx_wm_published(&w,1,6));assert(!hfx_wm_eligible(v,1,7,e[5].event_ns));assert(!hfx_wm_eligible(v,1,6,e[5].event_ns+1));
 HfxWmLate l={0};assert(!hfx_wm_late(&l,30*HFX_WM_SECOND,W));assert(!hfx_wm_late(&l,20*HFX_WM_SECOND,W));assert(hfx_wm_late(&l,20*HFX_WM_SECOND-1,W)==1);assert(hfx_wm_late(&l,15*HFX_WM_SECOND,W)==1);assert(hfx_wm_late(&l,15*HFX_WM_SECOND-1,W)==3);assert(l.high==30*HFX_WM_SECOND);
 assert(hfx_wm_late(&l,UINT64_MAX,W)==0);assert(hfx_wm_late(&l,0,W)==3);
 b[0]=1;assert(!hfx_wm_init(&w,e,6,3,rank,count,W));b[0]=2;e[0].offset=UINT64_MAX;assert(!hfx_wm_init(&w,e,6,3,rank,count,W));e[0].offset=24;
 e[1]=e[0];assert(!hfx_wm_init(&w,e,6,3,rank,count,W));
 size_t zero[]={0,0,0};assert(hfx_wm_init(&w,NULL,0,3,rank,zero,W));assert(hfx_wm_view(&w).done);
 puts("PASS source frontier, independent windows, equal-time rank, EOF, late flags, invalid indexes");return 0;
}
