#ifndef NDR_IDENTITY_REGISTRY_H
#define NDR_IDENTITY_REGISTRY_H
/* Experimental cold registry: one exclusive owner, one authoritative namespace.
 * Fixed disjoint ID extents, immutable records; no general forest attachment. */
#include "ndr_variable_arena.h"
#include <stdio.h>
#define IR_BOOT 64u
#define IR_BODY 48u
#define IR_SLOT 64u
static const uint8_t ir_marker[16]="HRID_COMMIT_0001";
typedef struct {uint32_t root;uint64_t base,count;uint8_t pair[16];} IrGrant;
typedef struct {int fd;uint8_t ns[16];uint32_t first_root;uint64_t first_node,extent,limit,slots;dev_t device;ino_t directory;bool hold;} Ir;
typedef enum {IR_HOLD,IR_NEW,IR_EXISTING,IR_UNCERTAIN} IrResult;
static inline bool ir_config(uint32_t root,uint64_t base,uint64_t extent,uint64_t limit){
    return root&&root<UINT32_MAX&&base&&base<UINT64_MAX&&extent&&extent<=UINT32_MAX/2u&&limit&&limit<=(uint64_t)UINT32_MAX-root&&limit<=(UINT64_MAX-base)/extent&&limit<=((uint64_t)INT64_MAX-IR_BOOT)/IR_SLOT;
}
static inline void ir_boot(const Ir*a,uint8_t b[IR_BOOT]){memset(b,0,IR_BOOT);memcpy(b,"HRIDREG1",8);memcpy(b+8,a->ns,16);aa_put(b+24,a->first_root);aa_put(b+32,a->first_node);aa_put(b+40,a->extent);aa_put(b+48,a->limit);}
static inline void ir_grant(const Ir*a,uint64_t i,const uint8_t pair[16],IrGrant*g){*g=(IrGrant){.root=(uint32_t)(a->first_root+i),.base=a->first_node+i*a->extent,.count=a->extent};memcpy(g->pair,pair,16);}
static inline void ir_body(const IrGrant*g,uint8_t b[IR_BODY]){memcpy(b,"HRIDEXT1",8);memcpy(b+8,g->pair,16);aa_put(b+24,g->root);aa_put(b+32,g->base);aa_put(b+40,g->count);}
/* 1 committed; 0 abandoned (zero/prefix marker); -1 inconsistent. */
static inline int ir_slot(const Ir*a,uint64_t i,IrGrant*g){
    uint8_t b[IR_BODY],want[IR_BODY],m[16];uint64_t pos=IR_BOOT+i*IR_SLOT;
    if(!aa_read(a->fd,pos+IR_BODY,m,sizeof m))return -1;
    if(memcmp(m,ir_marker,sizeof m)){size_t j=0;while(j<sizeof m&&m[j]==ir_marker[j])j++;return na_any(m+j,sizeof m-j)?-1:0;}
    if(!aa_read(a->fd,pos,b,sizeof b)||!na_any(b+8,16))return -1;
    ir_grant(a,i,b+8,g);ir_body(g,want);return memcmp(b,want,sizeof b)?-1:1;
}
static inline bool ir_open(Ir*a,int dir,const char*name,const uint8_t ns[16],uint32_t root,uint64_t base,uint64_t extent,uint64_t limit,bool create){
    if(!a)return false;
    *a=(Ir){.fd=-1,.hold=true};if(!va_name(name)||!ns||!na_any(ns,16)||!ir_config(root,base,extent,limit))return false;
    a->first_root=root;a->first_node=base;a->extent=extent;a->limit=limit;memcpy(a->ns,ns,16);
    struct stat st,ds;if(fstat(dir,&ds)||!S_ISDIR(ds.st_mode))goto bad;
    a->device=ds.st_dev;a->directory=ds.st_ino;if(!va_open_file(dir,name,create,&a->fd,&st))goto bad;
    uint8_t b[IR_BOOT],want[IR_BOOT];ir_boot(a,want);
    if(create){if(st.st_size||!aa_write(a->fd,want,sizeof want)||!aa_sync(a->fd)||!aa_sync(dir))goto bad;}
    else if(st.st_size<IR_BOOT||!aa_read(a->fd,0,b,sizeof b)||memcmp(b,want,sizeof b))goto bad;
    uint64_t used=create?0:(uint64_t)st.st_size-IR_BOOT;if(used>limit*IR_SLOT)goto bad;
    a->slots=used/IR_SLOT;
    /* Detect duplicate committed pair IDs. Cold O(N^2) validation, not hot path. */
    for(uint64_t i=0;i<a->slots;i++){IrGrant g;int z=ir_slot(a,i,&g);if(z<0)goto bad;if(!z)continue;
        for(uint64_t j=0;j<i;j++){IrGrant prev;int q=ir_slot(a,j,&prev);if(q<0||(q==1&&!memcmp(g.pair,prev.pair,16)))goto bad;}}
    if(used%IR_SLOT){if(!aa_zero(a->fd,IR_SLOT-used%IR_SLOT))goto bad;IrGrant g;if(ir_slot(a,a->slots,&g)!=0)goto bad;a->slots++;}
    if(!aa_sync(a->fd)||!aa_sync(dir))goto bad;
    a->hold=false;return true;
bad:if(a->fd>=0)close(a->fd);a->fd=-1;return false;
}
static inline bool ir_close(Ir*a){if(!a||a->fd<0)return false;int fd=a->fd;a->fd=-1;a->hold=true;return close(fd)==0;}
static inline IrResult ir_reserve(Ir*a,const uint8_t pair[16],IrGrant*out){
    if(!out)return IR_HOLD;
    *out=(IrGrant){0};if(!a||a->hold||!pair||!na_any(pair,16))return IR_HOLD;
    for(uint64_t i=0;i<a->slots;i++){IrGrant g;int z=ir_slot(a,i,&g);if(z<0){a->hold=true;return IR_HOLD;}if(z==1&&!memcmp(pair,g.pair,16)){*out=g;return IR_EXISTING;}}
    if(a->slots==a->limit)return IR_HOLD;
    IrGrant g;ir_grant(a,a->slots,pair,&g);uint8_t b[IR_BODY];ir_body(&g,b);
    if(!aa_write(a->fd,b,sizeof b)||!aa_sync(a->fd)||!aa_write(a->fd,ir_marker,sizeof ir_marker)||!aa_sync(a->fd)){a->hold=true;return IR_UNCERTAIN;}
    a->slots++;*out=g;return IR_NEW;
}
/* Open only a previously committed grant, bound to this registry. Arena pair
 * creation still requires trusted exclusive path ownership; never recreate a
 * lost arena under an old grant. Caller must choose fresh pair UUID to replace. */
static inline bool ir_open_arena(Ir*a,Va*v,int dir,const IrGrant*g,bool create){
    if(!a||a->hold||!v||!g||g->root<a->first_root)return false;
    uint64_t i=(uint64_t)g->root-a->first_root;IrGrant got;
    if(i>=a->slots||ir_slot(a,i,&got)!=1||got.base!=g->base||got.count!=g->count||memcmp(got.pair,g->pair,16))return false;
    struct stat st;if(fstat(dir,&st)||st.st_dev!=a->device||st.st_ino!=a->directory)return false;
    char dn[32],rn[32];int x=snprintf(dn,sizeof dn,"node-%08x.desc",(unsigned)got.root),y=snprintf(rn,sizeof rn,"node-%08x.refs",(unsigned)got.root);
    if(x<0||y<0||(size_t)x>=sizeof dn||(size_t)y>=sizeof rn)return false;
    return va_open(v,dir,dn,rn,got.pair,got.root,got.base,got.count,create);
}
#endif
