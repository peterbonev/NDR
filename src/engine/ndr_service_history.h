#ifndef NDR_HISTORY_LANES_H
#define NDR_HISTORY_LANES_H
/* One exclusive writer per registered capture worker; cold queries only after
 * join. No shared hot writes, atomics, locks, retries or packet copies. */
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#include <math.h>
#include "ndr_vlan_report.h"
#include "ndr_arena_ref.h"
#define HL_RING 617u
#define HL_WAYS 8u
#define HL_HOST 512u
#define HL_SERVICE 1024u
#define HL_MAX_WORKERS 8u
#define HL_REGS 64u
static const unsigned hl_windows[5]={1,5,10,60,600};
typedef struct {uint8_t ver,proto,ip[16];uint16_t port;HfxVlanDomain domain;} HlKey;
/* Fragments are rejected before bucket admission; the public sixth counter remains zero. */
typedef struct {uint64_t epoch,v[5];} HlBucket;
typedef struct {HlKey key;uint64_t last;bool used;} HlScope;
typedef struct {size_t scope_off,buckets_off,regs_off;unsigned cap;uint64_t packets,bytes,miss,late,full,recycled,overflow;} HlTable;
typedef struct {HlTable host,svc;uint64_t watermark,invalid;} HlLane;
typedef struct {HfxArena arena;size_t lane_off,scratch_off,scratch_cap;unsigned workers,hosts,services;bool capture_clock;} HfxHistory;
typedef struct {uint64_t v[5][6];uint8_t regs[HL_REGS];} HlTotals;
typedef struct {HlKey key;HlTotals totals;unsigned scope_id;} HlProfile;
static inline bool hl_add(uint64_t *a,uint64_t b){if(UINT64_MAX-*a<b)return false;*a+=b;return true;}
static inline int hl_cmp(const HlKey *a,const HlKey *b){
#define HL_CMP(x,y) do{if((x)!=(y))return (x)<(y)?-1:1;}while(0)
    HL_CMP(a->ver,b->ver);HL_CMP(a->proto,b->proto);HL_CMP(a->port,b->port);
    int c=memcmp(a->ip,b->ip,16);if(c)return c;
    HL_CMP(a->domain.namespace_id,b->domain.namespace_id);HL_CMP(a->domain.count,b->domain.count);
    for(unsigned i=0;i<a->domain.count;i++){HL_CMP(a->domain.tpid[i],b->domain.tpid[i]);HL_CMP(a->domain.vid[i],b->domain.vid[i]);}
#undef HL_CMP
    return 0;
}
static inline uint64_t hl_hash(const HlKey *k){uint64_t h=UINT64_C(14695981039346656037);uint8_t m[4]={k->ver,k->proto,(uint8_t)(k->port>>8),(uint8_t)k->port};for(unsigned i=0;i<4;i++)h=(h^m[i])*UINT64_C(1099511628211);for(unsigned i=0;i<16;i++)h=(h^k->ip[i])*UINT64_C(1099511628211);return hfx_vlan_mix(h,&k->domain);}
/* Immutable offsets after init; one slab per history instance. Lane ownership
 * is unchanged. Only the directory retains a native base pointer. Views below
 * require an initialized layout and in-range indices, never escape a call. */
static inline HlLane *hl_lane(const HfxHistory*h,unsigned w){return (HlLane *)(h->arena.base+h->lane_off)+(size_t)w;}
static inline HlScope *hl_scope(const HfxHistory*h,const HlTable*t,unsigned i){return (HlScope *)(h->arena.base+t->scope_off)+(size_t)i;}
static inline HlBucket *hl_buckets(const HfxHistory*h,const HlTable*t,unsigned i){return (HlBucket *)(h->arena.base+t->buckets_off)+(size_t)i*HL_RING;}
static inline uint8_t *hl_regs(const HfxHistory*h,const HlTable*t,unsigned i){return t->regs_off?h->arena.base+t->regs_off+(size_t)i*HL_RING*HL_REGS:NULL;}
static inline bool hl_table_layout(HlTable*t,size_t *end,unsigned cap,bool host){
    t->cap=cap;t->regs_off=0;
    return hfx_arena_place(end,cap,sizeof(HlScope),_Alignof(HlScope),&t->scope_off)&&
           hfx_arena_place(end,(size_t)cap*HL_RING,sizeof(HlBucket),_Alignof(HlBucket),&t->buckets_off)&&
           (!host||hfx_arena_place(end,(size_t)cap*HL_RING,HL_REGS,_Alignof(uint8_t),&t->regs_off));
}
static inline bool hl_layout(unsigned workers,unsigned hosts,unsigned services,HlLane layout[HL_MAX_WORKERS],size_t *lane,size_t *scratch,size_t *end){
    if(!workers||workers>HL_MAX_WORKERS||!hosts||hosts>HL_HOST||hosts%HL_WAYS||!services||services>HL_SERVICE||services%HL_WAYS)return false;
    *end=_Alignof(max_align_t);
    if(!hfx_arena_place(end,workers,sizeof(HlLane),_Alignof(HlLane),lane))return false;
    for(unsigned w=0;w<workers;w++)if(!hl_table_layout(&layout[w].host,end,hosts,true)||!hl_table_layout(&layout[w].svc,end,services,false))return false;
    return hfx_arena_place(end,(size_t)workers*(hosts>services?hosts:services),sizeof(uint32_t),_Alignof(uint32_t),scratch);
}
static inline bool hl_layout_valid(const HfxHistory*h){
    HlLane layout[HL_MAX_WORKERS]={0};size_t lane,scratch,end;
    if(!h||!hl_layout(h->workers,h->hosts,h->services,layout,&lane,&scratch,&end)||h->arena.bytes!=end||h->lane_off!=lane||h->scratch_off!=scratch||h->scratch_cap!=(size_t)h->workers*(h->hosts>h->services?h->hosts:h->services)||!hfx_arena_range(&h->arena,lane,(size_t)h->workers*sizeof(HlLane),_Alignof(HlLane)))return false;
    for(unsigned w=0;w<h->workers;w++)for(unsigned j=0;j<2;j++){
        const HlLane*l=hl_lane(h,w);const HlTable*t=j?&l->svc:&l->host,*e=j?&layout[w].svc:&layout[w].host;
        if(t->cap!=e->cap||t->scope_off!=e->scope_off||t->buckets_off!=e->buckets_off||t->regs_off!=e->regs_off)return false;
    }
    return true;
}
static inline void hfx_history_destroy(HfxHistory*h){if(h){bool clock=h->capture_clock;hfx_arena_end(&h->arena);*h=(HfxHistory){.capture_clock=clock};}}
static inline bool hl_init(HfxHistory*h,unsigned workers,unsigned hosts,unsigned services){
    HlLane layout[HL_MAX_WORKERS]={0};size_t lane,scratch,end;
    if(!h||h->arena.base||!hl_layout(workers,hosts,services,layout,&lane,&scratch,&end))return false;
    /* Local directory namespace; no external history references are issued. */
    if(!hfx_arena_init(&h->arena,UINT64_C(1),end))return false;
    h->workers=workers;h->hosts=hosts;h->services=services;h->lane_off=lane;h->scratch_off=scratch;h->scratch_cap=(size_t)workers*(hosts>services?hosts:services);
    for(unsigned w=0;w<workers;w++)*hl_lane(h,w)=layout[w];
    return true;
}
static inline bool hfx_history_init(HfxHistory*h,unsigned workers){return hl_init(h,workers,HL_HOST,HL_SERVICE);}
static inline void hl_hll(uint8_t*r,uint16_t port){uint64_t x=(uint64_t)port+UINT64_C(0x9e3779b97f4a7c15);x=(x^(x>>30))*UINT64_C(0xbf58476d1ce4e5b9);x=(x^(x>>27))*UINT64_C(0x94d049bb133111eb);x^=x>>31;unsigned i=(unsigned)(x&63u);x>>=6;unsigned rank=x?(unsigned)__builtin_clzll(x)-5u:59u;if(rank>r[i])r[i]=(uint8_t)rank;}
static inline unsigned hl_find(HfxHistory*h,HlTable*t,const HlKey*k,uint64_t sec){unsigned start=(unsigned)(hl_hash(k)%(t->cap/HL_WAYS))*HL_WAYS;unsigned empty=t->cap,old=t->cap;
    for(unsigned i=start;i<start+HL_WAYS;i++){HlScope*s=hl_scope(h,t,i);if(!s->used){if(empty==t->cap)empty=i;continue;}if(!hl_cmp(&s->key,k))return i;if(sec>s->last&&sec-s->last>HL_RING+15u&&(old==t->cap||s->last<hl_scope(h,t,old)->last))old=i;}
    unsigned i=empty!=t->cap?empty:old;if(i==t->cap)return i;HlScope*s=hl_scope(h,t,i);if(s->used){t->recycled++;memset(hl_buckets(h,t,i),0,HL_RING*sizeof(HlBucket));uint8_t*r=hl_regs(h,t,i);if(r)memset(r,0,HL_RING*HL_REGS);}s->used=true;s->key=*k;s->last=0;return i;
}
static inline void hl_miss(HlTable*t,uint64_t*reason){if(!hl_add(&t->miss,1)||!hl_add(reason,1))t->overflow=UINT64_MAX;}
static inline void hl_record(HfxHistory*h,HlTable*t,const HlKey*k,const PacketRecord*p,uint64_t sec,bool late){
    if(late){hl_miss(t,&t->late);return;}if(t->packets==UINT64_MAX||UINT64_MAX-t->bytes<p->wire_bytes){hl_miss(t,&t->overflow);return;}
    unsigned i=hl_find(h,t,k,sec);if(i==t->cap){hl_miss(t,&t->full);return;}HlScope*s=hl_scope(h,t,i);HlBucket*b=&hl_buckets(h,t,i)[sec%HL_RING];uint8_t*regs=hl_regs(h,t,i);if(b->epoch>sec){hl_miss(t,&t->late);return;}
    if(b->epoch!=sec){*b=(HlBucket){.epoch=sec};if(regs)memset(regs+(sec%HL_RING)*HL_REGS,0,HL_REGS);}
    uint64_t delta[5]={1,p->wire_bytes,p->protocol==6&&(p->tcp_flags&18u)==2u,p->protocol==6&&(p->tcp_flags&18u)==18u,p->protocol==6&&(p->tcp_flags&4u)!=0};
    for(unsigned j=0;j<5;j++)if(UINT64_MAX-b->v[j]<delta[j]){hl_miss(t,&t->overflow);return;}
    for(unsigned j=0;j<5;j++)b->v[j]+=delta[j];
    t->packets++;t->bytes+=p->wire_bytes;if(sec>s->last)s->last=sec;if(regs)hl_hll(regs+(sec%HL_RING)*HL_REGS,p->dport);
}
/* Caller: exclusive worker index, admitted full flow only. An invalid worker
 * is a caller contract violation: counts cannot equal admitted records. */
static inline void hfx_history_account(HfxHistory*h,unsigned w,const PacketRecord*p,uint64_t ns){
    if(w>=h->workers)return;
    HlLane*l=hl_lane(h,w);uint64_t sec=ns/UINT64_C(1000000000);
    if(!sec||!p||!p->have_ports||(p->ip_version!=4&&p->ip_version!=6)||(p->protocol!=6&&p->protocol!=17)||p->fragment||p->vlan_status!=HFX_VLAN_OK||!hfx_vlan_domain_valid(&p->vlan_domain)){if(!hl_add(&l->invalid,1))l->invalid=UINT64_MAX;return;}
    bool late=l->watermark>=sec&&l->watermark-sec>=HL_RING;if(sec>l->watermark)l->watermark=sec;
    HlKey k={.ver=p->ip_version,.proto=p->protocol,.domain=p->vlan_domain};memcpy(k.ip,p->dst,p->ip_version==4?4u:16u);hl_record(h,&l->host,&k,p,sec,late);k.port=p->dport;hl_record(h,&l->svc,&k,p,sec,late);
}
/* Cold aggregation uses one common clock anchor, not per-lane or per-key
 * anchors. Max across local capture clocks is deterministic after join. */
static inline uint64_t hl_anchor(const HfxHistory*h){uint64_t a=0;for(unsigned w=0;w<h->workers;w++)if(hl_lane(h,w)->watermark>a)a=hl_lane(h,w)->watermark;return a;}
static inline bool hl_totals(const HfxHistory*h,bool host,uint64_t *packets,uint64_t *bytes,uint64_t *miss){*packets=*bytes=*miss=0;for(unsigned w=0;w<h->workers;w++){const HlTable*t=host?&hl_lane(h,w)->host:&hl_lane(h,w)->svc;if(t->overflow||!hl_add(packets,t->packets)||!hl_add(bytes,t->bytes)||!hl_add(miss,t->miss))return false;}return true;}
static inline bool hfx_history_complete(const HfxHistory*h,uint64_t n){uint64_t hp,hb,hm,sp,sb,sm;if(!hl_layout_valid(h))return false;for(unsigned w=0;w<h->workers;w++)if(hl_lane(h,w)->invalid)return false;return hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm)&&hp==n&&sp==n&&!hm&&!sm&&hb==sb;}
/* Independent cold gate: both history byte totals must match the admitted track bytes. */
static inline bool hfx_history_complete_bytes(const HfxHistory*h,uint64_t n,uint64_t bytes){uint64_t hp,hb,hm,sp,sb,sm;return hfx_history_complete(h,n)&&hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm)&&hb==bytes&&sb==bytes;}
static inline bool hl_roll(const HfxHistory*h,const HlTable*t,unsigned i,uint64_t anchor,HlTotals*out){const HlBucket*ring=hl_buckets(h,t,i);const uint8_t*regs=hl_regs(h,t,i);for(unsigned age=0;age<600&&age<=anchor;age++){uint64_t sec=anchor-age;const HlBucket*b=&ring[sec%HL_RING];if(!sec||b->epoch!=sec)continue;for(unsigned w=0;w<5;w++)if(age<hl_windows[w])for(unsigned j=0;j<5;j++)if(!hl_add(&out->v[w][j],b->v[j]))return false;if(regs)for(unsigned j=0;j<HL_REGS;j++){uint8_t v=regs[(sec%HL_RING)*HL_REGS+j];if(v>out->regs[j])out->regs[j]=v;}}return true;}
static inline bool hl_query(const HfxHistory*h,bool host,const HlKey*k,uint64_t anchor,HlTotals*out){*out=(HlTotals){0};if(!hl_layout_valid(h))return false;for(unsigned w=0;w<h->workers;w++){const HlLane*l=hl_lane(h,w);const HlTable*t=host?&l->host:&l->svc;unsigned start=(unsigned)(hl_hash(k)%(t->cap/HL_WAYS))*HL_WAYS;for(unsigned i=start;i<start+HL_WAYS;i++){const HlScope*s=hl_scope(h,t,i);if(s->used&&!hl_cmp(&s->key,k)&&!hl_roll(h,t,i,anchor,out))return false;}}return true;}
static inline double hl_est(const uint8_t*r){double inv=0;unsigned zero=0;for(unsigned i=0;i<HL_REGS;i++){inv+=ldexp(1.0,-(int)r[i]);if(!r[i])zero++;}double raw=0.709*HL_REGS*HL_REGS/inv;return raw<=2.5*HL_REGS&&zero?HL_REGS*log((double)HL_REGS/zero):raw;}
/* Cold scratch holds lane/slot indices, never pointers. In-place heap sort
 * uses the explicit arena context (no globals, no allocation). */
static inline const HlTable*hl_ref_table(const HfxHistory*h,bool host,uint32_t ref){const HlLane*l=hl_lane(h,ref/HL_SERVICE);return host?&l->host:&l->svc;}
static inline const HlKey*hl_ref_key(const HfxHistory*h,bool host,uint32_t ref){return &hl_scope(h,hl_ref_table(h,host,ref),ref%HL_SERVICE)->key;}
static inline int hl_refcmp(const HfxHistory*h,bool host,uint32_t a,uint32_t b){return hl_cmp(hl_ref_key(h,host,a),hl_ref_key(h,host,b));}
static inline void hl_down(const HfxHistory*h,bool host,uint32_t*a,size_t n,size_t i){for(;;){size_t j=2*i+1;if(j>=n)return;if(j+1<n&&hl_refcmp(h,host,a[j],a[j+1])<0)j++;if(hl_refcmp(h,host,a[i],a[j])>=0)return;uint32_t x=a[i];a[i]=a[j];a[j]=x;i=j;}}
static inline bool hl_top(HfxHistory*h,bool host,uint64_t anchor,HlProfile top[8],unsigned *unique){size_t n=0;memset(top,0,8*sizeof *top);*unique=0;if(!hl_layout_valid(h))return false;uint32_t*a=(uint32_t *)(h->arena.base+h->scratch_off);
    for(unsigned w=0;w<h->workers;w++){const HlLane*l=hl_lane(h,w);const HlTable*t=host?&l->host:&l->svc;for(unsigned i=0;i<t->cap;i++)if(hl_scope(h,t,i)->used){if(n==h->scratch_cap)return false;a[n++]=w*HL_SERVICE+i;}}
    for(size_t i=n/2;i>0;i--)hl_down(h,host,a,n,i-1);
    for(size_t i=n;i>1;i--){uint32_t x=a[0];a[0]=a[i-1];a[i-1]=x;hl_down(h,host,a,i-1,0);}
    for(size_t i=0;i<n;){HlProfile p={.key=*hl_ref_key(h,host,a[i])};do{uint32_t r=a[i++];if(!hl_roll(h,hl_ref_table(h,host,r),r%HL_SERVICE,anchor,&p.totals))return false;}while(i<n&&!hl_cmp(&p.key,hl_ref_key(h,host,a[i])));if(!p.totals.v[4][0])continue;p.scope_id=++*unique;for(unsigned j=0;j<8;j++)if(p.totals.v[4][0]>top[j].totals.v[4][0]){for(unsigned q=7;q>j;q--)top[q]=top[q-1];top[j]=p;break;}}
    return true;
}
/* Keep diagnostics disjoint from accounted packet totals. Scope IDs are
 * canonical-key ranks among nonempty scopes at the common anchor. */
static inline void hfx_history_report(HfxHistory*h){
    if(!hl_layout_valid(h)){printf("\"service_history\":{\"aggregation_valid\":false,\"layout_valid\":false}");return;}
    uint64_t anchor=hl_anchor(h),hp=0,hb=0,hm=0,sp=0,sb=0,sm=0;
    bool ok=hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm);
    uint64_t invalid=0,late[2]={0},full[2]={0},recycled[2]={0},overflow[2]={0};
    for(unsigned w=0;w<h->workers;w++){
        HlLane*l=hl_lane(h,w);if(!hl_add(&invalid,l->invalid))ok=false;
        HlTable*t[2]={&l->host,&l->svc};
        for(unsigned j=0;j<2;j++)if(!hl_add(&late[j],t[j]->late)||!hl_add(&full[j],t[j]->full)||!hl_add(&recycled[j],t[j]->recycled)||!hl_add(&overflow[j],t[j]->overflow))ok=false;
    }
    printf("\"service_history\":{\"schema\":\"VLAN.5zi-worker-lanes\",\"clock\":\"%s\",\"anchor_second\":%" PRIu64 ",\"worker_lanes\":%u,\"window_s\":[1,5,10,60,600],\"time_buckets\":%u,\"host_capacity_per_lane\":%u,\"service_capacity_per_lane\":%u,",h->capture_clock?"capture_common_max":"receive_common_max",anchor,h->workers,HL_RING,hl_lane(h,0)->host.cap,hl_lane(h,0)->svc.cap);
    printf("\"host_packets\":%" PRIu64 ",\"service_packets\":%" PRIu64 ",\"host_wire_bytes\":%" PRIu64 ",\"service_wire_bytes\":%" PRIu64 ",\"host_missed_packets\":%" PRIu64 ",\"service_missed_packets\":%" PRIu64 ",\"invalid_records\":%" PRIu64,hp,sp,hb,sb,hm,sm,invalid);
    for(unsigned kind=0;kind<2;kind++){
        const char*name=kind?"service":"host";HlProfile top[8];unsigned unique=0;
        bool valid=hl_top(h,kind==0,anchor,top,&unique);ok=ok&&valid;
        printf(",\"%s_late\":%" PRIu64 ",\"%s_capacity_misses\":%" PRIu64 ",\"%s_recycled\":%" PRIu64 ",\"%s_overflow\":%" PRIu64,name,late[kind],name,full[kind],name,recycled[kind],name,overflow[kind]);
        printf(",\"%s_scopes_active\":%u,\"%s_profiles_top\":[",name,unique,name);
        if(valid)for(unsigned i=0;i<8&&top[i].totals.v[4][0];i++){
            if(i)printf(",");
            printf("{\"scope_id\":%u,\"protocol\":%u,\"port\":%u,\"anchor_second\":%" PRIu64,top[i].scope_id,(unsigned)top[i].key.proto,(unsigned)top[i].key.port,anchor);
            hfx_vlan_report_domain(&top[i].key.domain);
            printf(",\"packets\":[");for(unsigned j=0;j<5;j++)printf("%s%" PRIu64,j?",":"",top[i].totals.v[j][0]);
            printf("],\"wire_bytes\":[");for(unsigned j=0;j<5;j++)printf("%s%" PRIu64,j?",":"",top[i].totals.v[j][1]);
            printf("],\"syn_600\":%" PRIu64 ",\"synack_600\":%" PRIu64 ",\"rst_600\":%" PRIu64 ",\"fragments_600\":%" PRIu64,top[i].totals.v[4][2],top[i].totals.v[4][3],top[i].totals.v[4][4],top[i].totals.v[4][5]);
            if(!kind)printf(",\"distinct_dst_ports_hll64_est_600\":%.1f",hl_est(top[i].totals.regs));
            printf("}");
        }
        printf("]");
    }
    printf(",\"aggregation_valid\":%s}",ok?"true":"false");
}
#endif
