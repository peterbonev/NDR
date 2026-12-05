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
typedef struct {HlKey key;uint64_t last;HlBucket *b;uint8_t *regs;bool used;} HlScope;
typedef struct {HlScope *scope;HlBucket *buckets;uint8_t *regs;unsigned cap;uint64_t packets,bytes,miss,late,full,recycled,overflow;} HlTable;
typedef struct {HlTable host,svc;uint64_t watermark,invalid;} HlLane;
typedef struct {HlLane *lane;unsigned workers;HlScope **scratch;size_t scratch_cap;bool capture_clock;} HfxHistory;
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
static inline void hl_table_end(HlTable*t){free(t->scope);free(t->buckets);free(t->regs);*t=(HlTable){0};}
static inline bool hl_table_init(HlTable*t,unsigned cap,bool host){
    if(!cap||cap%HL_WAYS||cap>(host?HL_HOST:HL_SERVICE))return false;
    t->cap=cap;t->scope=calloc(cap,sizeof *t->scope);t->buckets=calloc((size_t)cap*HL_RING,sizeof *t->buckets);if(host)t->regs=calloc((size_t)cap*HL_RING,HL_REGS);
    if(!t->scope||!t->buckets||(host&&!t->regs)){hl_table_end(t);return false;}
    for(unsigned i=0;i<cap;i++){t->scope[i].b=t->buckets+(size_t)i*HL_RING;if(host)t->scope[i].regs=t->regs+(size_t)i*HL_RING*HL_REGS;}return true;
}
static inline void hfx_history_destroy(HfxHistory*h){if(h->lane)for(unsigned w=0;w<h->workers;w++){hl_table_end(&h->lane[w].host);hl_table_end(&h->lane[w].svc);}free(h->lane);free(h->scratch);h->lane=NULL;h->scratch=NULL;h->workers=0;h->scratch_cap=0;}
static inline bool hl_init(HfxHistory*h,unsigned workers,unsigned hosts,unsigned services){
    if(!workers||workers>HL_MAX_WORKERS||!hosts||hosts>HL_HOST||hosts%HL_WAYS||!services||services>HL_SERVICE||services%HL_WAYS)return false;
    h->workers=workers;h->lane=calloc(workers,sizeof *h->lane);h->scratch_cap=(size_t)workers*(hosts>services?hosts:services);h->scratch=calloc(h->scratch_cap,sizeof *h->scratch);
    if(!h->lane||!h->scratch){hfx_history_destroy(h);return false;}
    for(unsigned w=0;w<workers;w++)if(!hl_table_init(&h->lane[w].host,hosts,true)||!hl_table_init(&h->lane[w].svc,services,false)){hfx_history_destroy(h);return false;}
    return true;
}
static inline bool hfx_history_init(HfxHistory*h,unsigned workers){return hl_init(h,workers,HL_HOST,HL_SERVICE);}
static inline void hl_hll(uint8_t*r,uint16_t port){uint64_t x=(uint64_t)port+UINT64_C(0x9e3779b97f4a7c15);x=(x^(x>>30))*UINT64_C(0xbf58476d1ce4e5b9);x=(x^(x>>27))*UINT64_C(0x94d049bb133111eb);x^=x>>31;unsigned i=(unsigned)(x&63u);x>>=6;unsigned rank=x?(unsigned)__builtin_clzll(x)-5u:59u;if(rank>r[i])r[i]=(uint8_t)rank;}
static inline HlScope *hl_find(HlTable*t,const HlKey*k,uint64_t sec){unsigned start=(unsigned)(hl_hash(k)%(t->cap/HL_WAYS))*HL_WAYS;HlScope *empty=NULL,*old=NULL;
    for(unsigned i=0;i<HL_WAYS;i++){HlScope*s=&t->scope[start+i];if(!s->used){if(!empty)empty=s;continue;}if(!hl_cmp(&s->key,k))return s;if(sec>s->last&&sec-s->last>HL_RING+15u&&(!old||s->last<old->last))old=s;}
    HlScope*s=empty?empty:old;if(!s)return NULL;if(s->used){t->recycled++;memset(s->b,0,HL_RING*sizeof *s->b);if(s->regs)memset(s->regs,0,HL_RING*HL_REGS);}s->used=true;s->key=*k;s->last=0;return s;
}
static inline void hl_miss(HlTable*t,uint64_t*reason){if(!hl_add(&t->miss,1)||!hl_add(reason,1))t->overflow=UINT64_MAX;}
static inline void hl_record(HlTable*t,const HlKey*k,const PacketRecord*p,uint64_t sec,bool late){
    if(late){hl_miss(t,&t->late);return;}if(t->packets==UINT64_MAX||UINT64_MAX-t->bytes<p->wire_bytes){hl_miss(t,&t->overflow);return;}
    HlScope*s=hl_find(t,k,sec);if(!s){hl_miss(t,&t->full);return;}HlBucket*b=&s->b[sec%HL_RING];if(b->epoch>sec){hl_miss(t,&t->late);return;}
    if(b->epoch!=sec){*b=(HlBucket){.epoch=sec};if(s->regs)memset(s->regs+(sec%HL_RING)*HL_REGS,0,HL_REGS);}
    uint64_t delta[5]={1,p->wire_bytes,p->protocol==6&&(p->tcp_flags&18u)==2u,p->protocol==6&&(p->tcp_flags&18u)==18u,p->protocol==6&&(p->tcp_flags&4u)!=0};
    for(unsigned j=0;j<5;j++)if(UINT64_MAX-b->v[j]<delta[j]){hl_miss(t,&t->overflow);return;}
    for(unsigned j=0;j<5;j++)b->v[j]+=delta[j];
    t->packets++;t->bytes+=p->wire_bytes;if(sec>s->last)s->last=sec;if(s->regs)hl_hll(s->regs+(sec%HL_RING)*HL_REGS,p->dport);
}
/* Caller: exclusive worker index, admitted full flow only. An invalid worker
 * is a caller contract violation: counts cannot equal admitted records. */
static inline void hfx_history_account(HfxHistory*h,unsigned w,const PacketRecord*p,uint64_t ns){
    if(w>=h->workers)return;
    HlLane*l=&h->lane[w];uint64_t sec=ns/UINT64_C(1000000000);
    if(!sec||!p||!p->have_ports||(p->ip_version!=4&&p->ip_version!=6)||(p->protocol!=6&&p->protocol!=17)||p->fragment||p->vlan_status!=HFX_VLAN_OK||!hfx_vlan_domain_valid(&p->vlan_domain)){if(!hl_add(&l->invalid,1))l->invalid=UINT64_MAX;return;}
    bool late=l->watermark>=sec&&l->watermark-sec>=HL_RING;if(sec>l->watermark)l->watermark=sec;
    HlKey k={.ver=p->ip_version,.proto=p->protocol,.domain=p->vlan_domain};memcpy(k.ip,p->dst,p->ip_version==4?4u:16u);hl_record(&l->host,&k,p,sec,late);k.port=p->dport;hl_record(&l->svc,&k,p,sec,late);
}
/* Cold aggregation uses one common clock anchor, not per-lane or per-key
 * anchors. Max across local capture clocks is deterministic after join. */
static inline uint64_t hl_anchor(const HfxHistory*h){uint64_t a=0;for(unsigned w=0;w<h->workers;w++)if(h->lane[w].watermark>a)a=h->lane[w].watermark;return a;}
static inline bool hl_totals(const HfxHistory*h,bool host,uint64_t *packets,uint64_t *bytes,uint64_t *miss){*packets=*bytes=*miss=0;for(unsigned w=0;w<h->workers;w++){const HlTable*t=host?&h->lane[w].host:&h->lane[w].svc;if(t->overflow||!hl_add(packets,t->packets)||!hl_add(bytes,t->bytes)||!hl_add(miss,t->miss))return false;}return true;}
static inline bool hfx_history_complete(const HfxHistory*h,uint64_t n){uint64_t hp,hb,hm,sp,sb,sm;for(unsigned w=0;w<h->workers;w++)if(h->lane[w].invalid)return false;return hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm)&&hp==n&&sp==n&&!hm&&!sm&&hb==sb;}
/* Independent cold gate: both history byte totals must match the admitted track bytes. */
static inline bool hfx_history_complete_bytes(const HfxHistory*h,uint64_t n,uint64_t bytes){uint64_t hp,hb,hm,sp,sb,sm;return hfx_history_complete(h,n)&&hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm)&&hb==bytes&&sb==bytes;}
static inline bool hl_roll(const HlScope*s,uint64_t anchor,HlTotals*out){for(unsigned age=0;age<600&&age<=anchor;age++){uint64_t sec=anchor-age;const HlBucket*b=&s->b[sec%HL_RING];if(!sec||b->epoch!=sec)continue;for(unsigned w=0;w<5;w++)if(age<hl_windows[w])for(unsigned j=0;j<5;j++)if(!hl_add(&out->v[w][j],b->v[j]))return false;if(s->regs)for(unsigned j=0;j<HL_REGS;j++){uint8_t v=s->regs[(sec%HL_RING)*HL_REGS+j];if(v>out->regs[j])out->regs[j]=v;}}return true;}
static inline bool hl_query(const HfxHistory*h,bool host,const HlKey*k,uint64_t anchor,HlTotals*out){*out=(HlTotals){0};for(unsigned w=0;w<h->workers;w++){const HlTable*t=host?&h->lane[w].host:&h->lane[w].svc;unsigned start=(unsigned)(hl_hash(k)%(t->cap/HL_WAYS))*HL_WAYS;for(unsigned i=0;i<HL_WAYS;i++){const HlScope*s=&t->scope[start+i];if(s->used&&!hl_cmp(&s->key,k)&&!hl_roll(s,anchor,out))return false;}}return true;}
static inline double hl_est(const uint8_t*r){double inv=0;unsigned zero=0;for(unsigned i=0;i<HL_REGS;i++){inv+=ldexp(1.0,-(int)r[i]);if(!r[i])zero++;}double raw=0.709*HL_REGS*HL_REGS/inv;return raw<=2.5*HL_REGS&&zero?HL_REGS*log((double)HL_REGS/zero):raw;}
static inline int hl_refcmp(const void*a,const void*b){return hl_cmp(&(*(HlScope*const*)a)->key,&(*(HlScope*const*)b)->key);}
/* Cold-only top eight, merge exact canonical keys across all worker lanes. */
static inline bool hl_top(HfxHistory*h,bool host,uint64_t anchor,HlProfile top[8],unsigned *unique){size_t n=0;memset(top,0,8*sizeof *top);*unique=0;for(unsigned w=0;w<h->workers;w++){HlTable*t=host?&h->lane[w].host:&h->lane[w].svc;for(unsigned i=0;i<t->cap;i++)if(t->scope[i].used){if(n==h->scratch_cap)return false;h->scratch[n++]=&t->scope[i];}}
    qsort(h->scratch,n,sizeof *h->scratch,hl_refcmp);for(size_t i=0;i<n;){HlProfile p={.key=h->scratch[i]->key};do{if(!hl_roll(h->scratch[i],anchor,&p.totals))return false;i++;}while(i<n&&!hl_cmp(&p.key,&h->scratch[i]->key));if(!p.totals.v[4][0])continue;p.scope_id=++*unique;for(unsigned j=0;j<8;j++)if(p.totals.v[4][0]>top[j].totals.v[4][0]){for(unsigned q=7;q>j;q--)top[q]=top[q-1];top[j]=p;break;}}
    return true;
}
/* Keep diagnostics disjoint from accounted packet totals. Scope IDs are
 * canonical-key ranks among nonempty scopes at the common anchor. */
static inline void hfx_history_report(HfxHistory*h){
    uint64_t anchor=hl_anchor(h),hp=0,hb=0,hm=0,sp=0,sb=0,sm=0;
    bool ok=hl_totals(h,true,&hp,&hb,&hm)&&hl_totals(h,false,&sp,&sb,&sm);
    uint64_t invalid=0,late[2]={0},full[2]={0},recycled[2]={0},overflow[2]={0};
    for(unsigned w=0;w<h->workers;w++){
        HlLane*l=&h->lane[w];if(!hl_add(&invalid,l->invalid))ok=false;
        HlTable*t[2]={&l->host,&l->svc};
        for(unsigned j=0;j<2;j++)if(!hl_add(&late[j],t[j]->late)||!hl_add(&full[j],t[j]->full)||!hl_add(&recycled[j],t[j]->recycled)||!hl_add(&overflow[j],t[j]->overflow))ok=false;
    }
    printf("\"service_history\":{\"schema\":\"VLAN.5zi-worker-lanes\",\"clock\":\"%s\",\"anchor_second\":%" PRIu64 ",\"worker_lanes\":%u,\"window_s\":[1,5,10,60,600],\"time_buckets\":%u,\"host_capacity_per_lane\":%u,\"service_capacity_per_lane\":%u,",h->capture_clock?"capture_common_max":"receive_common_max",anchor,h->workers,HL_RING,h->lane[0].host.cap,h->lane[0].svc.cap);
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
