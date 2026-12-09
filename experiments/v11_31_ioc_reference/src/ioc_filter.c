#include "ioc_filter.h"
#include <string.h>
static uint32_t u32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint64_t u64(const uint8_t *p){return ((uint64_t)u32(p)<<32)|u32(p+4);}
static const uint8_t *row(const ioc_view *v,uint32_t i){return v->bytes+16u+(size_t)i*IOC_ROW_BYTES;}
static int valid_key(const uint8_t *k){
    unsigned n=((unsigned)k[1]<<8)|k[2];
    if(!n||n>512u||k[0]<1||k[0]>7)return 0;
    switch(k[0]){
        case 1: if(!((n==5&&k[3]==4)||(n==17&&k[3]==6)))return 0; break;
        case 2: if(!((n==7&&k[3]==4)||(n==19&&k[3]==6))||!(k[n+1]|k[n+2]))return 0; break;
        case 3: if(n>253)return 0; break;
        case 5: if(n!=32)return 0; break;
        case 6: if(n!=20)return 0; break;
        case 7: if(n!=16)return 0; break;
        default: break;
    }
    if(k[0]==3||k[0]==4)for(unsigned j=3;j<3+n;j++)if(k[j]<33||k[j]>126)return 0;
    for(unsigned j=3+n;j<IOC_KEY_BYTES;j++)if(k[j])return 0;
    return 1;
}
int ioc_open(ioc_view *out,const void *bytes,size_t length){
    if(!out)return 0;
    *out=(ioc_view){0};
    if(!bytes||length<16)return 0;
    const uint8_t *p=bytes;
    if(memcmp(p,"HFXIOC1\0",8)||u32(p+12)!=IOC_ROW_BYTES)return 0;
    uint32_t count=u32(p+8);
    if((length-16)%IOC_ROW_BYTES||(length-16)/IOC_ROW_BYTES!=count)return 0;
    ioc_view v={p,count}; unsigned group=0;
    for(uint32_t i=0;i<count;i++){
        const uint8_t *r=row(&v,i);
        if(!valid_key(r)||u64(r+IOC_KEY_BYTES)>=u64(r+IOC_KEY_BYTES+8))return 0;
        int cmp=i?memcmp(row(&v,i-1),r,IOC_KEY_BYTES):-1;
        if(cmp>0)return 0;
        if(cmp==0){if(memcmp(row(&v,i-1)+IOC_KEY_BYTES+16,r+IOC_KEY_BYTES+16,32)>=0)return 0; group++;}else group=1;
        if(group>IOC_MAX_HITS)return 0;
    }
    *out=v;return 1;
}
ioc_result ioc_lookup(const ioc_view *v,const uint8_t key[IOC_KEY_BYTES],uint64_t now,ioc_hits *hits){
    if(!hits)return IOC_INVALID;
    hits->n=0;
    if(!v||!v->bytes||!key||!valid_key(key))return IOC_INVALID;
    uint32_t lo=0,hi=v->count;
    while(lo<hi){uint32_t m=lo+(hi-lo)/2;if(memcmp(row(v,m),key,IOC_KEY_BYTES)<0)lo=m+1;else hi=m;}
    for(uint32_t i=lo;i<v->count;i++){
        const uint8_t *r=row(v,i);if(memcmp(r,key,IOC_KEY_BYTES))break;
        if(u64(r+IOC_KEY_BYTES)<=now&&now<u64(r+IOC_KEY_BYTES+8)){
            if(hits->n==IOC_MAX_HITS){hits->n=0;return IOC_INVALID;}
            hits->record_offsets[hits->n++]=16u+(uint64_t)i*IOC_ROW_BYTES;
        }
    }
    return hits->n?IOC_CANDIDATE:IOC_MISS;
}
