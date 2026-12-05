#ifndef HFX_NDR_AUTHORITY_ARENA_H
#define HFX_NDR_AUTHORITY_ARENA_H
/* Included after PacketRecord. Directory registration is cold only.
 * Root versions and object generations still belong to the owning pools.
 * Authority allocations and atomic words are never relocated while in use. */
#include "ndr_vlan5i_ingress.h"
#include "ndr_vlan5k_rate.h"
#include "ndr_slab_directory.h"
/* Owner labels distinguish these shared, non-shard regions. */
enum {HFX_AUTH_TARGET_STRUCT=1,HFX_AUTH_TARGET_HOT,HFX_AUTH_SOURCE_STRUCT,
      HFX_AUTH_SOURCE_HOT,HFX_AUTH_RATE,HFX_AUTH_JOURNAL};
static inline bool hfx_sd_auth_regions(const ndr5_Arena*a,unsigned owner,HfxSlabRegion r[2]){
    if(!ndr5_layout_valid(a))return false;
    r[0]=(HfxSlabRegion){a->root_off,a->roots,sizeof(ndr5_A64),_Alignof(ndr5_A64),HFX_SD_AUTH_ROOT,owner};
    r[1]=(HfxSlabRegion){a->node_off,a->roots+ndr5_W,(size_t)a->words*sizeof(ndr5_A64),_Alignof(ndr5_A64),HFX_SD_AUTH_NODE,owner};
    return true;
}
static inline void hfx_sd_auth_parts(Ndr5h*g,ndr5_Arena*r,ndr5_Arena*a[5]){
    a[0]=&g->p.target.structural;a[1]=&g->p.target.hot;a[2]=&g->p.source.structural;a[3]=&g->p.source.hot;a[4]=r;
}
static inline bool hfx_sd_auth_idle(Ndr5h*g){
    if(!g)return false;
    for(unsigned w=0;w<ndr5_W;w++)if(ndr5_registered(&g->p,w)||g->p.target.held[w].held||g->p.source.held[w].held||g->ticket[w].pending)return false;
    return true;
}
/* Preflight all six descriptors, so invalid input never registers a prefix.
 * Cold exclusive directory writer and genuine allocation lifetime required. */
static inline bool hfx_sd_authority(HfxSlabDirectory*d,Ndr5h*g,ndr5_Arena*rate){
    if(!d||!d->initialized||d->sealed||d->issued>HFX_SD_CAP-6||!hfx_sd_auth_idle(g)||!rate||!h_journal_valid(g))return false;
    ndr5_Arena*a[5];hfx_sd_auth_parts(g,rate,a);
    HfxArena*slab[6];HfxSlabRegion r[6][2];
    for(unsigned i=0;i<5;i++){if(!hfx_sd_auth_regions(a[i],i+1,r[i]))return false;slab[i]=&a[i]->arena;}
    if(a[0]->words!=ndr5_WAYS*ndr5_SW||a[1]->words!=H_WORDS||a[2]->words!=ndr5_WAYS*ndr5_SW||a[3]->words!=ndr5_EW||rate->words!=K_WORDS||
       a[0]->roots!=a[2]->roots||a[1]->roots!=a[0]->roots*ndr5_WAYS*3u||a[3]->roots!=a[2]->roots*ndr5_WAYS||g->p.target.stride!=3||g->p.source.stride!=1)return false;
    slab[5]=&g->journal_arena;r[5][0]=(HfxSlabRegion){g->journal_off,g->capacity,sizeof(HJournal),_Alignof(HJournal),HFX_SD_EPISODE_RECORD,HFX_AUTH_JOURNAL};
    for(unsigned i=0;i<6;i++){
        if(!hfx_sd_disjoint(d,slab[i],0)||!hfx_sd_regions(slab[i],r[i],i==5?1:2))return false;
        uintptr_t x=(uintptr_t)slab[i]->base;
        for(unsigned j=0;j<i;j++){uintptr_t y=(uintptr_t)slab[j]->base;if(x<y+slab[j]->bytes&&y<x+slab[i]->bytes)return false;}
    }
    for(unsigned i=0;i<6;i++)if(!hfx_sd_register(d,slab[i],r[i],i==5?1:2))return false;
    return true;
}
static inline bool hfx_sd_authority_retire(HfxSlabDirectory*d,Ndr5h*g,ndr5_Arena*rate){
    if(!d||!d->initialized||d->sealed||!hfx_sd_auth_idle(g)||!rate)return false;
    ndr5_Arena*a[5];hfx_sd_auth_parts(g,rate,a);HfxArena*slab[6];
    for(unsigned i=0;i<5;i++)slab[i]=&a[i]->arena;
    slab[5]=&g->journal_arena;
    for(unsigned i=0;i<6;i++){
        HfxSlabEntry*e=hfx_sd_mut(d,slab[i]->slab_id);
        if(!e||e->arena.base!=slab[i]->base||e->arena.bytes!=slab[i]->bytes)return false;
        for(unsigned j=0;j<i;j++)if(slab[i]->slab_id==slab[j]->slab_id)return false;
    }
    for(unsigned i=0;i<6;i++)if(!hfx_sd_retire(d,slab[i]))return false;
    return true;
}
#endif
