/* HF-X NDR V11.4: read-only bounded per-service evidence ring.
 * C11 / CPU-only / no kernel-network replay, no mmap, no scheduler.
 * This implementation measures observed packet evidence, NOT attack verdicts.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>
#include <limits.h>
#include <arpa/inet.h> /* inet_pton text parsing only; creates no sockets */
#define MAX_FRAME (16u*1024u*1024u)
#define RING_SECS 617u
#define INDEX_CAP (1u<<15)
#define MAX_SCOPES 2048u
#define WCOUNT 5u
#define NTRACK 2u
static const uint32_t WINDOWS[WCOUNT]={1,5,10,60,600};
static const uint32_t DELAYS[NTRACK]={10,15};
typedef struct {
    uint8_t ipver, proto, src[16], dst[16], tcpflags;
    uint16_t sport, dport;
    bool ports, first_mf, nonfirst, ip_trunc;
} Packet;

static uint16_t be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static uint32_t u32(const uint8_t *p,bool le){
    return le? ((uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24)):
        (((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]);
}
static bool response_port(uint16_t port){
    switch(port){case 53:case 123:case 161:case 1900:case 389:case 11211:case 19:case 3702:case 10001:return true;
    default:return false;}
}
static bool parse_packet(const uint8_t *frame,size_t n,uint32_t dlt,Packet *p, bool *non_ip){
    size_t off=0, len; uint16_t typ=0;
    memset(p,0,sizeof *p); *non_ip=false;
    if(dlt==1){
        if(n<14)return false;
        typ=be16(frame+12);off=14;
        for(int i=0;i<4 && (typ==0x8100 || typ==0x88a8 || typ==0x9100);i++){
            if(n-off<4)return false;
            typ=be16(frame+off+2);off+=4;
        }
        if(typ!=0x0800 && typ!=0x86dd){*non_ip=true;return false;}
    } else if(dlt==113){
        if(n<16)return false;
        typ=be16(frame+14);off=16;
        if(typ!=0x0800 && typ!=0x86dd){*non_ip=true;return false;}
    } else if(dlt==276){
        if(n<20)return false;
        typ=be16(frame);off=20;
        if(typ!=0x0800 && typ!=0x86dd){*non_ip=true;return false;}
    } else if(dlt!=101)return false;
    if(off>=n)return false;
    const uint8_t *ip=frame+off;len=n-off;
    uint8_t ver=(uint8_t)(ip[0]>>4),proto=0;
    size_t trans=0, ip_total=0;
    if(ver==4){
        if(typ==0x86dd || len<20)return false;
        size_t ihl=(size_t)(ip[0]&15u)*4u;
        if(ihl<20 || len<ihl)return false;
        ip_total=be16(ip+2);
        if(ip_total<ihl)return false;
        if(len<ip_total)p->ip_trunc=true;
        if(len>ip_total)len=ip_total;
        uint16_t frag=be16(ip+6);
        p->first_mf=(frag&0x2000u)!=0 && (frag&0x1fffu)==0;
        p->nonfirst=(frag&0x1fffu)!=0;
        p->ipver=4;memcpy(p->src,ip+12,4);memcpy(p->dst,ip+16,4);
        proto=ip[9];trans=ihl;
    } else if(ver==6){
        if(typ==0x0800 || len<40)return false;
        ip_total=40u+be16(ip+4);
        if(ip_total==40)return false; /* jumbograms are intentionally unsupported */
        if(len<ip_total)p->ip_trunc=true;
        if(len>ip_total)len=ip_total;
        p->ipver=6;memcpy(p->src,ip+8,16);memcpy(p->dst,ip+24,16);
        proto=ip[6];trans=40;
        for(int i=0;i<8;i++){
            if(proto!=0 && proto!=43 && proto!=60 && proto!=44 && proto!=51)break;
            if(trans+2>len)return false;
            uint8_t nxt=ip[trans];size_t extlen;
            if(proto==44){
                extlen=8;if(trans+extlen>len)return false;
                uint16_t x=be16(ip+trans+2);
                p->nonfirst=(x&0xfff8u)!=0;
                p->first_mf=((x&0xfff8u)==0 && (x&1u)!=0);
            }else if(proto==51)extlen=((size_t)ip[trans+1]+2u)*4u;
            else extlen=((size_t)ip[trans+1]+1u)*8u;
            if(extlen<8 || trans+extlen>len)return false;
            trans+=extlen;proto=nxt;
            if(p->nonfirst)break;
        }
    }else{*non_ip=true;return false;}
    p->proto=proto;
    if(p->nonfirst)return true;
    if(proto==6 || proto==17){
        size_t need=proto==6?20u:8u;
        if(trans+need>len){p->ip_trunc=true;return true;}
        p->sport=be16(ip+trans);p->dport=be16(ip+trans+2);
        if(proto==6){
            size_t hdr=(size_t)(ip[trans+12]>>4)*4u;
            if(hdr<20 || trans+hdr>len){p->ip_trunc=true;return true;}
            p->tcpflags=ip[trans+13];
        }
        p->ports=true;
    }
    return true;
}

enum { KIND_HOST=1, KIND_SERVICE=2, KIND_REFLECTION=3 };
typedef struct {
    uint64_t packets, wire_bytes, in_packets, out_packets;
    uint64_t syn, synack, rst, response_hints, first_frag, nonfirst_frag;
} Metric;
typedef struct {int64_t sec; Metric track[NTRACK];} Bucket;
typedef struct {uint8_t ipver, proto, ip[16],kind;uint16_t port;} ScopeKey;
typedef struct {
    ScopeKey key;
    Bucket *ring;
    uint32_t id;
    uint64_t generation;
    int64_t first_seen, last_seen, finalized[NTRACK];
    uint64_t arrival_packets, late10, late15;
    Metric accepted[NTRACK], rolling[NTRACK][WCOUNT], peak[NTRACK][WCOUNT];
    uint64_t peak_bytes[NTRACK][WCOUNT];
    int64_t peak_sec[NTRACK][WCOUNT], peak_bytes_sec[NTRACK][WCOUNT];
} Scope;
typedef struct {
    uint64_t records, parsed, rejected, non_ip, cap_trunc, ip_trunc;
    uint64_t late10, late15, regressions, too_old, missing_ports, unassigned;
    uint64_t scoped_events, overflow[4], invariant_failures, total_wire_bytes;
    uint64_t retired_scopes, total_scope_generations;
    Metric retired_accepted[NTRACK];
    int64_t next_possible_evict;
    int64_t earliest_us, latest_us;
    bool have_time;
    uint32_t linktype;
    uint32_t max_scopes, scope_count;
    uint32_t table[INDEX_CAP];
    Scope *scopes;
    uint8_t protected_ips[16][16], protected_ver[16];
    uint32_t protected_count;
} Context;
static void incr(Metric *s,const Packet *p,uint32_t wire,bool outbound){
    s->packets++;s->wire_bytes+=wire;
    if(outbound)s->out_packets++;else s->in_packets++;
    if(p->proto==6 && p->ports){
        if((p->tcpflags&18u)==2u)s->syn++;
        if((p->tcpflags&18u)==18u)s->synack++;
        if(p->tcpflags&4u)s->rst++;
    }
    if(p->ports && response_port(p->sport))s->response_hints++;
    if(p->first_mf)s->first_frag++;
    if(p->nonfirst)s->nonfirst_frag++;
}
static void m_add(Metric *a,const Metric *b){
#define X(f) a->f+=b->f
    X(packets);X(wire_bytes);X(in_packets);X(out_packets);X(syn);X(synack);X(rst);X(response_hints);X(first_frag);X(nonfirst_frag);
#undef X
}
static bool m_sub(Metric *a,const Metric *b){
#define CHECK(f) if(a->f < b->f)return false
    CHECK(packets);CHECK(wire_bytes);CHECK(in_packets);CHECK(out_packets);CHECK(syn);CHECK(synack);CHECK(rst);CHECK(response_hints);CHECK(first_frag);CHECK(nonfirst_frag);
#undef CHECK
#define X(f) a->f-=b->f
    X(packets);X(wire_bytes);X(in_packets);X(out_packets);X(syn);X(synack);X(rst);X(response_hints);X(first_frag);X(nonfirst_frag);
#undef X
    return true;
}
static uint64_t mix_bytes(uint64_t h,const uint8_t *s,size_t n){
    for(size_t i=0;i<n;i++){h^=s[i];h*=UINT64_C(1099511628211);}return h;
}
static bool same_key(const ScopeKey *a,const ScopeKey *b){
    return a->ipver==b->ipver && a->proto==b->proto && a->kind==b->kind &&
        a->port==b->port && memcmp(a->ip,b->ip,16)==0;
}
static uint64_t keyhash(const ScopeKey *k){
    uint8_t flags[5]={k->ipver,k->proto,k->kind,(uint8_t)(k->port>>8),(uint8_t)k->port};
    uint64_t h=mix_bytes(UINT64_C(14695981039346656037),flags,5);
    return mix_bytes(h,k->ip,16);
}

static void finalize_scope(Context *c,Scope *s,unsigned tr,int64_t until);
/* Back-shift deletion keeps linear-probe chains valid without tombstones. */
static void erase_index(Context *c,uint32_t index){
    uint32_t slot=(uint32_t)(keyhash(&c->scopes[index].key)&(INDEX_CAP-1u));
    while(c->table[slot]!=index+1u)slot=(slot+1u)&(INDEX_CAP-1u);
    uint32_t hole=slot,next=(slot+1u)&(INDEX_CAP-1u);
    while(c->table[next]){
        uint32_t home=(uint32_t)(keyhash(&c->scopes[c->table[next]-1].key)&(INDEX_CAP-1u));
        if(((next-home)&(INDEX_CAP-1u))>=((next-hole)&(INDEX_CAP-1u))){
            c->table[hole]=c->table[next];hole=next;
        }
        next=(next+1u)&(INDEX_CAP-1u);
    }
    c->table[hole]=0;
}
static int recycled_index(Context *c,int64_t newest){
    if(newest<c->next_possible_evict)return -1;
    int best=-1;int64_t oldest=INT64_MAX;
    for(uint32_t i=0;i<c->scope_count;i++){
        const Scope *s=&c->scopes[i];
        if(s->last_seen<oldest){oldest=s->last_seen;best=(int)i;}
    }
    c->next_possible_evict=oldest+RING_SECS;
    if(best<0 || newest-oldest < RING_SECS)return -1;
    return best;
}
static Scope *get_scope(Context *c,const ScopeKey *key,int64_t sec,int64_t newest){
    uint32_t slot=(uint32_t)(keyhash(key)&(INDEX_CAP-1u));
    for(uint32_t tries=0;tries<INDEX_CAP;tries++,slot=(slot+1)&(INDEX_CAP-1u)){
        uint32_t found=c->table[slot];
        if(found){Scope *s=&c->scopes[found-1];if(same_key(&s->key,key))return s;continue;}
        uint32_t index=c->scope_count;
        Bucket *preserved=NULL;
        if(c->scope_count>=c->max_scopes){
            int evicted=recycled_index(c,newest);
            if(evicted<0){c->overflow[key->kind]++;return NULL;}
            Scope *old=&c->scopes[evicted];
            for(unsigned tr=0;tr<NTRACK;tr++){
                finalize_scope(c,old,tr,old->last_seen+600);
                m_add(&c->retired_accepted[tr],&old->accepted[tr]);
            }
            preserved=old->ring;
            erase_index(c,(uint32_t)evicted);
            index=(uint32_t)evicted;
            memset(old,0,sizeof *old);
            c->retired_scopes++;
            /* Recompute insertion position: back-shift deletion may move entries. */
            slot=(uint32_t)(keyhash(key)&(INDEX_CAP-1u));
            while(c->table[slot])slot=(slot+1u)&(INDEX_CAP-1u);
        }
        Scope *s=&c->scopes[index];
        s->ring=preserved?preserved:calloc(RING_SECS,sizeof *s->ring);
        if(!s->ring){c->overflow[key->kind]++;return NULL;}
        /* Slot stamps must not accidentally match zero-valued test timestamps. */
        for(size_t j=0;j<RING_SECS;j++){
            memset(&s->ring[j],0,sizeof s->ring[j]);
            s->ring[j].sec=INT64_MIN;
        }
        s->key=*key;s->first_seen=sec;s->last_seen=sec;
        if(index==c->scope_count)c->scope_count++;
        s->id=index+1u;s->generation=++c->total_scope_generations;
        for(unsigned tr=0;tr<NTRACK;tr++)s->finalized[tr]=sec-1;
        c->table[slot]=index+1u;
        return s;
    }
    c->overflow[key->kind]++;
    return NULL;
}
static const Metric *bucket_at(const Scope *s,int64_t sec,unsigned tr){
    if(sec<0)return NULL;
    const Bucket *b=&s->ring[(uint64_t)sec%RING_SECS];
    return b->sec==sec?&b->track[tr]:NULL;
}
static void finalize_scope(Context *c,Scope *s,unsigned tr,int64_t until){
    if(until<=s->finalized[tr])return;
    /* Keep work bounded across large timestamp gaps, e.g. 28 days in UDP-Lag.
       All rolling windows become zero after 600 empty seconds. */
    int64_t end=until;
    if(until>s->last_seen+600)end=s->last_seen+600;
    for(int64_t t=s->finalized[tr]+1;t<=end;t++){
        const Metric *now=bucket_at(s,t,tr);
        for(unsigned w=0;w<WCOUNT;w++){
            if(now)m_add(&s->rolling[tr][w],now);
            const Metric *old=bucket_at(s,t-(int64_t)WINDOWS[w],tr);
            if(old && !m_sub(&s->rolling[tr][w],old))c->invariant_failures++;
            if(s->rolling[tr][w].wire_bytes>s->peak_bytes[tr][w]){
                s->peak_bytes[tr][w]=s->rolling[tr][w].wire_bytes;
                s->peak_bytes_sec[tr][w]=t;
            }
            if(s->rolling[tr][w].packets>s->peak[tr][w].packets){
                s->peak[tr][w]=s->rolling[tr][w];
                s->peak_sec[tr][w]=t;
            }
        }
    }
    s->finalized[tr]=until;
    if(end<until)memset(s->rolling[tr],0,sizeof s->rolling[tr]);
}
static void record_scope(Context *c,const ScopeKey *key,int64_t sec,
                         int64_t event_us,int64_t newest_us,uint32_t wire,const Packet *p,bool outbound){
    Scope *s=get_scope(c,key,sec,newest_us/INT64_C(1000000));if(!s)return;
    /* Complete the previously finalized range BEFORE modifying ring slots. */
    for(unsigned tr=0;tr<NTRACK;tr++)
        finalize_scope(c,s,tr,((newest_us-(int64_t)DELAYS[tr]*INT64_C(1000000))/INT64_C(1000000))-1);
    s->arrival_packets++;
    if(sec>s->last_seen)s->last_seen=sec;
    int64_t age_us=newest_us-event_us;
    if(age_us>INT64_C(10000000))s->late10++;
    if(age_us>INT64_C(15000000))s->late15++;
    if(age_us>INT64_C(15000000))return;
    Bucket *b=&s->ring[(uint64_t)sec%RING_SECS];
    if(b->sec!=sec){memset(b,0,sizeof *b);b->sec=sec;}
    for(unsigned tr=0;tr<NTRACK;tr++){
        if(age_us>(int64_t)DELAYS[tr]*INT64_C(1000000) || sec<=s->finalized[tr])continue;
        incr(&b->track[tr],p,wire,outbound);
        incr(&s->accepted[tr],p,wire,outbound);
    }
    c->scoped_events++;
}
static bool is_protected(const Context *c,uint8_t ver,const uint8_t ip[16]){
    for(unsigned i=0;i<c->protected_count;i++)
        if(c->protected_ver[i]==ver && !memcmp(c->protected_ips[i],ip,16))return true;
    return false;
}
static ScopeKey key_of(const uint8_t ip[16],uint8_t ipver,uint8_t proto,uint16_t port,uint8_t kind){
    ScopeKey k={0};memcpy(k.ip,ip,16);k.ipver=ipver;k.proto=proto;k.port=port;k.kind=kind;return k;
}
static void dispatch(Context *c,const Packet *p,int64_t sec,int64_t event_us,int64_t newest_us,uint32_t wire){
    bool directed=c->protected_count!=0;
    bool inbound=directed?is_protected(c,p->ipver,p->dst):true;
    bool outbound=directed?is_protected(c,p->ipver,p->src):false;
    if(!inbound && !outbound){c->unassigned++;return;}
    /* Host scope counts all incoming IP protocols, including incomplete fragments. */
    if(inbound){
        ScopeKey host=key_of(p->dst,p->ipver,0,0,KIND_HOST);
        record_scope(c,&host,sec,event_us,newest_us,wire,p,false);
    }
    if(!p->ports || (p->proto!=6 && p->proto!=17))return;
    const uint8_t *service_ip=p->dst;
    uint16_t port=p->dport;
    bool service_out=false;
    if(directed){
        if(!inbound && outbound){service_ip=p->src;port=p->sport;service_out=true;}
    }else{
        /* Heuristic direction inference only in observed-destination mode.
           SYN/ACK and source well-known service ports imply server -> client. */
        if((p->proto==6 && (p->tcpflags&18u)==18u) ||
           (p->sport>0 && p->sport<1024 && p->dport>=1024)){
            service_ip=p->src;port=p->sport;service_out=true;
        }
    }
    ScopeKey svc=key_of(service_ip,p->ipver,p->proto,port,KIND_SERVICE);
    record_scope(c,&svc,sec,event_us,newest_us,wire,p,service_out);
    /* Reflection channel is NOT a claimed local service; it groups unsolicited
       responses by victim IP and external protocol source port. */
    if(inbound && (response_port(p->sport) ||
        (p->proto==6 && (p->tcpflags&18u)==18u))){
        ScopeKey ref=key_of(p->dst,p->ipver,p->proto,p->sport,KIND_REFLECTION);
        record_scope(c,&ref,sec,event_us,newest_us,wire,p,false);
    }
}
static uint32_t read32(const uint8_t *p,bool le){return u32(p,le);}
static bool read_exact(FILE *f,uint8_t *data,size_t n){return fread(data,1,n,f)==n;}
static int scan(FILE *f,Context *c){
    uint8_t header[24];if(!read_exact(f,header,24))return 1;
    bool le;
    if(!memcmp(header,"\xd4\xc3\xb2\xa1",4) || !memcmp(header,"\x4d\x3c\xb2\xa1",4))le=true;
    else if(!memcmp(header,"\xa1\xb2\xc3\xd4",4) || !memcmp(header,"\xa1\xb2\x3c\x4d",4))le=false;
    else return 2;
    bool nano=(header[0]==0x4d || (header[0]==0xa1 && header[1]==0xb2 && header[2]==0x3c));
    uint32_t snap=read32(header+16,le),dlt=read32(header+20,le)&0xffffu;
    if((le?header[4]!=2 ||header[5]!=0 ||header[6]!=4 ||header[7]!=0:
        header[4]!=0 ||header[5]!=2 ||header[6]!=0 ||header[7]!=4) ||
       snap==0 || snap>MAX_FRAME || (dlt!=1 && dlt!=101 && dlt!=113 && dlt!=276))return 3;
    c->linktype=dlt;
    uint8_t *frame=malloc(snap);if(!frame)return 4;
    int rc=0;
    for(;;){
        uint8_t rh[16];size_t got=fread(rh,1,16,f);
        if(got==0){if(ferror(f))rc=5;break;}
        if(got!=16){rc=6;break;}
        uint32_t s=read32(rh,le),sub=read32(rh+4,le),cap=read32(rh+8,le),orig=read32(rh+12,le);
        if(cap>snap || orig<cap || sub >=(nano?1000000000u:1000000u)){rc=7;break;}
        if(!read_exact(f,frame,cap)){rc=8;break;}
        c->records++;c->total_wire_bytes+=orig;
        if(cap<orig)c->cap_trunc++;
        int64_t us=(int64_t)s*INT64_C(1000000)+(int64_t)(nano?sub/1000u:sub);
        if(!c->have_time){c->earliest_us=us;c->latest_us=us;c->have_time=true;}
        else{
            if(us<c->earliest_us)c->earliest_us=us;
            if(us<c->latest_us){c->regressions++;
                if(c->latest_us-us>INT64_C(10000000))c->late10++;
                if(c->latest_us-us>INT64_C(15000000))c->late15++;
            }else c->latest_us=us;
        }
        int64_t sec=(int64_t)s;
        if(c->latest_us-us>INT64_C(15000000))c->too_old++;
        Packet p;bool non_ip=false;
        if(!parse_packet(frame,cap,dlt,&p,&non_ip)){
            if(non_ip)c->non_ip++;else c->rejected++;
            continue;
        }
        c->parsed++;
        if(p.ip_trunc)c->ip_trunc++;
        if((p.proto==6 || p.proto==17) && !p.ports)c->missing_ports++;
        dispatch(c,&p,sec,us,c->latest_us,orig);
    }
    free(frame);
    if(rc)return rc;
    /* EOF flush is offline-only; live operation must wait for actual watermark. */
    for(uint32_t i=0;i<c->scope_count;i++){
        Scope *sc=&c->scopes[i];
        for(unsigned tr=0;tr<NTRACK;tr++)finalize_scope(c,sc,tr,sc->last_seen);
    }
    return 0;
}
static const char *kind_name(unsigned k){
    return k==KIND_HOST?"host":k==KIND_SERVICE?"service":"reflection_channel";
}
static const char *proto_name(unsigned p){
    return p==6?"TCP":p==17?"UDP":p==0?"ALL":"OTHER";
}
static void print_metric(const Metric *m){
    printf("{\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"in\":%" PRIu64
           ",\"out\":%" PRIu64 ",\"syn\":%" PRIu64 ",\"synack\":%" PRIu64
           ",\"rst\":%" PRIu64 ",\"response_hints\":%" PRIu64
           ",\"first_frag\":%" PRIu64 ",\"nonfirst_frag\":%" PRIu64 "}",
           m->packets,m->wire_bytes,m->in_packets,m->out_packets,m->syn,m->synack,
           m->rst,m->response_hints,m->first_frag,m->nonfirst_frag);
}
static int cmp_scope(const void *pa,const void *pb){
    const Scope *const *a=pa,*const *b=pb;
    if((*a)->accepted[1].packets>(*b)->accepted[1].packets)return -1;
    if((*a)->accepted[1].packets<(*b)->accepted[1].packets)return 1;
    return ((*a)->id>(*b)->id)-((*a)->id<(*b)->id);
}
static void report(const Context *c,const char *name,uint32_t top){
    printf("{\"schema\":\"hfx.ndr.v11_4.observation.v1\",\"source\":\"%s\",",name);
    printf("\"ground_truth\":\"UNVERIFIED\",\"ssm_admission\":\"HOLD\",");
    printf("\"mode\":\"%s\",\"protected_hosts\":%u,\"eof_flush\":true,",
           c->protected_count?"explicit_protected_host":"observed_destination_unverified",c->protected_count);
    printf("\"records\":%" PRIu64 ",\"parsed\":%" PRIu64 ",\"linktype\":%u,",
           c->records,c->parsed,c->linktype);
    printf("\"wire_bytes\":%" PRIu64 ",\"duration_s\":%.6f,",
           c->total_wire_bytes,(c->latest_us-c->earliest_us)/1000000.0);
    printf("\"capture_quality\":{\"non_ip\":%" PRIu64 ",\"malformed_or_unsupported\":%" PRIu64 ",\"cap_truncated\":%" PRIu64 ",\"ip_truncated\":%" PRIu64 ",\"missing_l4_ports\":%" PRIu64 "},",
           c->non_ip,c->rejected,c->cap_trunc,c->ip_trunc,c->missing_ports);
    printf("\"watermark_file_order\":{\"late10_us\":%" PRIu64 ",\"late15_us\":%" PRIu64 ",\"regressions\":%" PRIu64 ",\"late15_bucket\":%" PRIu64 "},",
           c->late10,c->late15,c->regressions,c->too_old);
    printf("\"scope_quality\":{\"count\":%u,\"capacity\":%u,\"overflow_host\":%" PRIu64 ",\"overflow_service\":%" PRIu64 ",\"overflow_reflection\":%" PRIu64 ",\"unassigned_packets\":%" PRIu64 ",\"accounted_events\":%" PRIu64 ",\"invariant_failures\":%" PRIu64 ",\"retired_scopes\":%" PRIu64 ",\"generations\":%" PRIu64 "},",
           c->scope_count,c->max_scopes,c->overflow[1],c->overflow[2],c->overflow[3],c->unassigned,c->scoped_events,c->invariant_failures,c->retired_scopes,c->total_scope_generations);
    printf("\"retired_accepted_10\":");print_metric(&c->retired_accepted[0]);
    printf(",\"retired_accepted_15\":");print_metric(&c->retired_accepted[1]);
    printf(",");
    Scope **sorted=malloc((c->scope_count?c->scope_count:1u)*sizeof *sorted);
    if(!sorted){fputs("cannot allocate sorted report index\n",stderr);return;}
    for(uint32_t i=0;i<c->scope_count;i++)sorted[i]=(Scope *)&c->scopes[i];
    qsort(sorted,c->scope_count,sizeof *sorted,cmp_scope);
    printf("\"scopes\":[");
    bool first_reported=true;
    for(uint8_t kind=KIND_HOST;kind<=KIND_REFLECTION;kind++){
      uint32_t included=0;
      for(uint32_t i=0;i<c->scope_count && included<top;i++){
        const Scope *s=sorted[i];if(s->key.kind!=kind)continue;
        if(!first_reported)putchar(',');
        first_reported=false;included++;
        printf("{\"id\":%u,\"generation\":%" PRIu64 ",\"kind\":\"%s\",\"proto\":\"%s\",\"port\":%u,\"ipver\":%u,\"arrival_packets\":%" PRIu64 ",\"late10\":%" PRIu64 ",\"late15\":%" PRIu64 ",",
               s->id,s->generation,kind_name(s->key.kind),proto_name(s->key.proto),s->key.port,s->key.ipver,
               s->arrival_packets,s->late10,s->late15);
        printf("\"accepted_10\":");print_metric(&s->accepted[0]);
        printf(",\"accepted_15\":");print_metric(&s->accepted[1]);
        printf(",\"peaks\":{");
        for(unsigned tr=0;tr<NTRACK;tr++){
            if(tr)putchar(',');
            printf("\"%us\":[",DELAYS[tr]);
            for(unsigned w=0;w<WCOUNT;w++){
                if(w)putchar(',');
                printf("{\"window\":%u,\"end_sec\":%" PRId64 ",\"metric\":",WINDOWS[w],s->peak_sec[tr][w]);
                print_metric(&s->peak[tr][w]);
                printf(",\"peak_bytes\":%" PRIu64 ",\"peak_bytes_end_sec\":%" PRId64 "}",
                       s->peak_bytes[tr][w],s->peak_bytes_sec[tr][w]);
            }
            putchar(']');
        }
        printf("}}");
      }
    }
    printf("]}\n");free(sorted);
}
static bool parse_ip(const char *s,uint8_t out[16],uint8_t *ver){
    memset(out,0,16);
    if(inet_pton(AF_INET,s,out)==1){*ver=4;return true;}
    if(inet_pton(AF_INET6,s,out)==1){*ver=6;return true;}
    return false;
}
int main(int argc,char **argv){
    if(argc<2){fprintf(stderr,"usage: %s <capture.pcap|-> [--protect ip] [--max-scopes n] [--top n] [--id label]\n",argv[0]);return 2;}
    const char *path=argv[1],*name="capture";uint32_t max=512,top=12;
    Context *c=calloc(1,sizeof *c);if(!c)return 4;
    for(int i=2;i<argc;i++){
        if(!strcmp(argv[i],"--protect") && i+1<argc){
            if(c->protected_count>=16 || !parse_ip(argv[++i],c->protected_ips[c->protected_count],&c->protected_ver[c->protected_count])){
                fputs("invalid protected address\n",stderr);free(c);return 2;}
            c->protected_count++;
        }else if(!strcmp(argv[i],"--max-scopes") && i+1<argc){
            char *tail=NULL;unsigned long v=strtoul(argv[++i],&tail,10);
            if(!*argv[i] || *tail || v<1 || v>MAX_SCOPES){fputs("invalid capacity\n",stderr);free(c);return 2;}max=(uint32_t)v;
        }else if(!strcmp(argv[i],"--top") && i+1<argc){
            char *tail=NULL;unsigned long v=strtoul(argv[++i],&tail,10);
            if(!*argv[i] || *tail || v>MAX_SCOPES){fputs("invalid report limit\n",stderr);free(c);return 2;}top=(uint32_t)v;
        }else if(!strcmp(argv[i],"--id") && i+1<argc)name=argv[++i];
        else{fputs("invalid argument\n",stderr);free(c);return 2;}
    }
    for(const char *p=name;*p;p++)if(*p=='"' || *p=='\\' || (unsigned char)*p<32){fputs("invalid report identifier\n",stderr);free(c);return 2;}
    c->max_scopes=max;c->scopes=calloc(max,sizeof *c->scopes);
    if(!c->scopes){free(c);return 4;}
    FILE *f=!strcmp(path,"-")?stdin:fopen(path,"rb");
    if(!f){perror("open PCAP");free(c->scopes);free(c);return 3;}
    int rc=scan(f,c);if(f!=stdin)fclose(f);
    if(!rc && !c->invariant_failures)report(c,name,top);
    else fprintf(stderr,"scan failed code=%d invariant_failures=%" PRIu64 "\n",rc,c->invariant_failures);
    for(uint32_t i=0;i<c->scope_count;i++)free(c->scopes[i].ring);
    int failed=rc || c->invariant_failures;
    free(c->scopes);free(c);
    return failed?1:0;
}
