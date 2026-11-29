/* HF-X NDR V11.3: read-only, bounded C11 stage-1 PCAP evidence scanner.
 * Classic PCAP only. No sockets, packet replay, database, mmap or scheduler.
 * Emits observations, NOT authoritative malicious/benign labels.
 * Linux gzip: gzip -dc trace.pcap.gz | ./ndr_stage1 - trace.pcap.gz
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>
#include <limits.h>

#define MAX_FRAME (16u*1024u*1024u)
#define SESSION_CAP (1u<<18)
#define NUM_WINDOWS 5u
static const uint32_t WINDOWS[NUM_WINDOWS]={1,5,10,60,600};

typedef struct {
    uint8_t ipver, proto, src[16], dst[16], tcpflags;
    uint16_t sport, dport;
    bool ports, first_mf, nonfirst, ip_trunc;
} Packet;

typedef struct {
    int64_t second;
    uint64_t packets, bytes, tcp, udp, icmp, gre, esp;
    uint64_t syn, synack, rst, response_port, first_mf, nonfirst;
} Sec;

typedef struct {
    uint8_t ipver, proto, a[16], b[16];
    uint16_t ap, bp;
    uint64_t count_a, count_b;
    uint8_t flags_a, flags_b, used, syn_side, phase;
} Session;

typedef struct {
    uint64_t records, parsed, rejected, non_ip, cap_trunc, ip_trunc;
    uint64_t tcp, udp, icmp, gre, esp, other, syn, synack, rst;
    uint64_t response_port, first_mf, nonfirst, missing_ports;
    uint64_t late10, late15, regressions, gaps60;
    uint64_t wire_total, wire_parsed_total, session_count, session_bidir, session_unidir;
    uint64_t session_syn_unidir, handshake_complete, handshake_pending;
    int64_t min_us, max_us, latest_us, previous_us;
    bool had_previous, had_latest;
    Sec *sec; size_t sec_len, sec_cap;
    Session *sessions;
    uint64_t session_overflow;
    uint64_t peak_packets[NUM_WINDOWS], peak_bytes[NUM_WINDOWS];
    uint64_t peak_syn[NUM_WINDOWS], peak_synack[NUM_WINDOWS], peak_response[NUM_WINDOWS];
} Context;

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
static int endpoint_cmp(const uint8_t a[16],uint16_t ap,const uint8_t b[16],uint16_t bp){
    int v=memcmp(a,b,16);return v?v:(ap<bp?-1:ap>bp?1:0);
}
static uint64_t mix_bytes(uint64_t h,const uint8_t *s,size_t n){
    for(size_t i=0;i<n;i++){h^=s[i];h*=UINT64_C(1099511628211);}return h;
}
static void record_session(Context *c,const Packet *p){
    if(!p->ports || (p->proto!=6 && p->proto!=17))return;
    bool rev=endpoint_cmp(p->src,p->sport,p->dst,p->dport)>0;
    const uint8_t *a=rev?p->dst:p->src,*b=rev?p->src:p->dst;
    uint16_t ap=rev?p->dport:p->sport,bp=rev?p->sport:p->dport;
    uint8_t meta[]={p->ipver,p->proto,(uint8_t)(ap>>8),(uint8_t)ap,(uint8_t)(bp>>8),(uint8_t)bp};
    uint64_t h=mix_bytes(UINT64_C(14695981039346656037),meta,sizeof meta);
    h=mix_bytes(h,a,16);h=mix_bytes(h,b,16);
    for(size_t i=0;i<SESSION_CAP;i++){
        Session *s=&c->sessions[(h+i)&(SESSION_CAP-1u)];
        if(!s->used){
            s->used=1;s->ipver=p->ipver;s->proto=p->proto;s->ap=ap;s->bp=bp;
            memcpy(s->a,a,16);memcpy(s->b,b,16);c->session_count++;
        }
        if(s->ipver==p->ipver && s->proto==p->proto && s->ap==ap && s->bp==bp &&
           memcmp(s->a,a,16)==0 && memcmp(s->b,b,16)==0){
            if(rev){s->count_b++;s->flags_b|=p->tcpflags;}
            else{s->count_a++;s->flags_a|=p->tcpflags;}
            /* Observe only complete, in-order SYN -> SYN/ACK -> ACK on one 5-tuple.
               A pending handshake is NOT evidence that a remote server dropped it. */
            if(p->proto==6){
                unsigned side=rev?2u:1u;
                if((p->tcpflags&18u)==2u && s->phase==0){s->phase=1;s->syn_side=(uint8_t)side;}
                else if((p->tcpflags&18u)==18u && s->phase==1 && s->syn_side!=side)s->phase=2;
                else if((p->tcpflags&18u)==16u && s->phase==2 && s->syn_side==side)s->phase=3;
            }
            return;
        }
    }
    c->session_overflow++;
}
static bool add_second(Context *c,int64_t sec,const Packet *p,uint32_t wire){
    size_t lo=0,hi=c->sec_len;
    while(lo<hi){size_t m=lo+(hi-lo)/2;if(c->sec[m].second<sec)lo=m+1;else hi=m;}
    if(lo==c->sec_len || c->sec[lo].second!=sec){
        if(c->sec_len==c->sec_cap){
            size_t next=c->sec_cap?c->sec_cap*2u:256u;
            if(next>1000000u)return false;
            Sec *a=realloc(c->sec,next*sizeof *a);if(!a)return false;
            c->sec=a;c->sec_cap=next;
        }
        memmove(c->sec+lo+1,c->sec+lo,(c->sec_len-lo)*sizeof *c->sec);
        memset(c->sec+lo,0,sizeof *c->sec);c->sec[lo].second=sec;c->sec_len++;
    }
    Sec *v=&c->sec[lo];v->packets++;v->bytes+=wire;
    switch(p->proto){case 6:v->tcp++;break;case 17:v->udp++;break;case 1:case 58:v->icmp++;break;case 47:v->gre++;break;case 50:v->esp++;break;}
    if(p->proto==6 && p->ports){
        if((p->tcpflags&18)==2)v->syn++;
        if((p->tcpflags&18)==18)v->synack++;
        if(p->tcpflags&4)v->rst++;
    }
    if(p->ports && (p->proto==6 || p->proto==17) && response_port(p->sport))v->response_port++;
    if(p->first_mf)v->first_mf++;
    if(p->nonfirst)v->nonfirst++;
    return true;
}
static uint64_t field(const Sec *s,int kind){
    switch(kind){case 0:return s->packets;case 1:return s->bytes;case 2:return s->syn;
    case 3:return s->synack;default:return s->response_port;}
}
static void window_peaks(Context *c){
    for(unsigned w=0;w<NUM_WINDOWS;w++){
        size_t left=0;uint64_t totals[5]={0};
        for(size_t right=0;right<c->sec_len;right++){
            const Sec *r=&c->sec[right];
            for(int j=0;j<5;j++)totals[j]+=field(r,j);
            while(left<=right && r->second-c->sec[left].second >=(int64_t)WINDOWS[w]){
                for(int j=0;j<5;j++)totals[j]-=field(&c->sec[left],j);
                left++;
            }
            if(totals[0]>c->peak_packets[w])c->peak_packets[w]=totals[0];
            if(totals[1]>c->peak_bytes[w])c->peak_bytes[w]=totals[1];
            if(totals[2]>c->peak_syn[w])c->peak_syn[w]=totals[2];
            if(totals[3]>c->peak_synack[w])c->peak_synack[w]=totals[3];
            if(totals[4]>c->peak_response[w])c->peak_response[w]=totals[4];
        }
    }
}
static bool read_exact(FILE *f,uint8_t *data,size_t n){return fread(data,1,n,f)==n;}
static int scan(FILE *f,Context *c,uint32_t *linktype){
    uint8_t header[24];if(!read_exact(f,header,24))return 1;
    bool le;
    if(memcmp(header,"\xd4\xc3\xb2\xa1",4)==0 || memcmp(header,"\x4d\x3c\xb2\xa1",4)==0)le=true;
    else if(memcmp(header,"\xa1\xb2\xc3\xd4",4)==0 || memcmp(header,"\xa1\xb2\x3c\x4d",4)==0)le=false;
    else return 2;
    bool nano=(header[0]==0x4d || (header[0]==0xa1 && header[1]==0xb2 && header[2]==0x3c));
    uint32_t snap=u32(header+16,le),dlt=u32(header+20,le)&0xffffu;
    if((le?header[4]!=2 ||header[5]!=0 ||header[6]!=4 ||header[7]!=0:
        header[4]!=0 ||header[5]!=2 ||header[6]!=0 ||header[7]!=4) ||
       snap==0 || snap>MAX_FRAME || (dlt!=1 && dlt!=101 && dlt!=113 && dlt!=276))return 3;
    *linktype=dlt;
    uint8_t *frame=malloc(snap);if(!frame)return 4;
    int rc=0;
    for(;;){
        uint8_t rh[16];size_t got=fread(rh,1,16,f);
        if(got==0){if(ferror(f))rc=5;break;}
        if(got!=16){rc=6;break;}
        uint32_t s=u32(rh,le),sub=u32(rh+4,le),cap=u32(rh+8,le),orig=u32(rh+12,le);
        if(cap>snap || orig<cap || sub >=(nano?1000000000u:1000000u)){rc=7;break;}
        if(!read_exact(f,frame,cap)){rc=8;break;}
        c->records++;c->wire_total+=orig;
        if(orig>cap)c->cap_trunc++;
        int64_t us=(int64_t)s*INT64_C(1000000)+(int64_t)(nano?(sub/1000u):sub);
        if(!c->had_latest){c->min_us=us;c->max_us=us;c->latest_us=us;c->had_latest=true;}
        else{
            if(us<c->min_us)c->min_us=us;
            if(us>c->max_us)c->max_us=us;
            if(us<c->latest_us){
                c->regressions++;
                if(c->latest_us-us>INT64_C(10000000))c->late10++;
                if(c->latest_us-us>INT64_C(15000000))c->late15++;
            }else c->latest_us=us;
        }
        if(c->had_previous && us>c->previous_us+INT64_C(60000000))c->gaps60++;
        c->previous_us=us;c->had_previous=true;
        Packet p;bool non_ip=false;
        if(!parse_packet(frame,cap,dlt,&p,&non_ip)){
            if(non_ip)c->non_ip++;else c->rejected++;
            continue;
        }
        c->parsed++;c->wire_parsed_total+=orig;
        if(p.ip_trunc)c->ip_trunc++;
        if(p.first_mf)c->first_mf++;
        if(p.nonfirst)c->nonfirst++;
        if((p.proto==6 || p.proto==17) && !p.ports)c->missing_ports++;
        switch(p.proto){case 6:c->tcp++;break;case 17:c->udp++;break;
            case 1:case 58:c->icmp++;break;case 47:c->gre++;break;case 50:c->esp++;break;default:c->other++;}
        if(p.proto==6 && p.ports){
            if((p.tcpflags&18)==2)c->syn++;
            if((p.tcpflags&18)==18)c->synack++;
            if(p.tcpflags&4)c->rst++;
        }
        if(p.ports && (p.proto==6 || p.proto==17) && response_port(p.sport))c->response_port++;
        record_session(c,&p);
        if(!add_second(c,us/1000000,&p,orig)){rc=9;break;}
    }
    free(frame);
    if(rc)return rc;
    for(size_t i=0;i<SESSION_CAP;i++){
        Session *s=&c->sessions[i];if(!s->used)continue;
        if(s->proto==6 && s->phase==3)c->handshake_complete++;
        if(s->proto==6 && s->phase>0 && s->phase<3)c->handshake_pending++;
        if(s->count_a && s->count_b)c->session_bidir++;
        else{
            c->session_unidir++;
            if(s->proto==6 && ((s->flags_a|s->flags_b)&2u))c->session_syn_unidir++;
        }
    }
    window_peaks(c);return 0;
}
static void print_report(const Context *c,const char *name,uint32_t linktype){
    /* name is a caller-provided report identifier, not a feature supplied to the SSM. */
    printf("{\"schema\":\"hfx.ndr.v11_3.observation.v1\",\"source\":\"%s\",",name);
    printf("\"ground_truth\":\"UNVERIFIED\",\"ssm_admission\":\"HOLD\",");
    printf("\"linktype\":%" PRIu32 ",\"records\":%" PRIu64 ",\"parsed\":%" PRIu64 ",",linktype,c->records,c->parsed);
    printf("\"wire_bytes\":%" PRIu64 ",\"wire_bytes_parsed_l3\":%" PRIu64 ",\"duration_s\":%.6f,",c->wire_total,c->wire_parsed_total,(c->max_us-c->min_us)/1000000.0);
    printf("\"first_ts_us\":%" PRId64 ",\"last_ts_us\":%" PRId64 ",",c->min_us,c->max_us);
    printf("\"protocols\":{\"tcp\":%" PRIu64 ",\"udp\":%" PRIu64 ",\"icmp\":%" PRIu64 ",\"gre\":%" PRIu64 ",\"esp\":%" PRIu64 ",\"other\":%" PRIu64 "},",c->tcp,c->udp,c->icmp,c->gre,c->esp,c->other);
    printf("\"tcp_flags\":{\"syn_noack\":%" PRIu64 ",\"synack\":%" PRIu64 ",\"rst\":%" PRIu64 "},",c->syn,c->synack,c->rst);
    printf("\"responses_by_source_port_hint\":%" PRIu64 ",",c->response_port);
    printf("\"sessions\":{\"keys\":%" PRIu64 ",\"bidirectional\":%" PRIu64 ",\"unidirectional\":%" PRIu64 ",\"syn_seen_unidirectional\":%" PRIu64 ",\"observed_handshake_complete\":%" PRIu64 ",\"observed_handshake_pending\":%" PRIu64 ",\"overflow\":%" PRIu64 "},",c->session_count,c->session_bidir,c->session_unidir,c->session_syn_unidir,c->handshake_complete,c->handshake_pending,c->session_overflow);
    printf("\"capture_quality\":{\"non_ip\":%" PRIu64 ",\"malformed_or_unsupported\":%" PRIu64 ",\"cap_truncated\":%" PRIu64 ",\"ip_truncated\":%" PRIu64 ",\"missing_l4_ports\":%" PRIu64 ",\"first_mf\":%" PRIu64 ",\"nonfirst_fragments\":%" PRIu64 ",\"timestamp_gaps_over_60s\":%" PRIu64 "},",c->non_ip,c->rejected,c->cap_trunc,c->ip_trunc,c->missing_ports,c->first_mf,c->nonfirst,c->gaps60);
    printf("\"file_order_watermarks\":{\"late10\":%" PRIu64 ",\"late15\":%" PRIu64 ",\"regressions\":%" PRIu64 "},",c->late10,c->late15,c->regressions);
    printf("\"rolling_peaks\":[");
    for(unsigned i=0;i<NUM_WINDOWS;i++){
        if(i)putchar(',');
        printf("{\"seconds\":%u,\"packets\":%" PRIu64 ",\"wire_bytes\":%" PRIu64 ",\"syn_noack\":%" PRIu64 ",\"synack\":%" PRIu64 ",\"response_port_hint\":%" PRIu64 "}",WINDOWS[i],c->peak_packets[i],c->peak_bytes[i],c->peak_syn[i],c->peak_synack[i],c->peak_response[i]);
    }
    printf("],\"candidate_flags\":{\"g01_high_1s_packet_rate\":%s,\"g02_syn_dominance\":%s,\"g04_response_port_dominance\":%s,\"g04_synack_dominance\":%s}}\n",
        c->peak_packets[0]>=1000?"true":"false",
        c->syn>=1000 && c->syn > c->synack*3u?"true":"false",
        c->response_port>=1000 && c->response_port>c->parsed/2u?"true":"false",
        c->synack>=1000 && c->synack>c->syn*3u?"true":"false");
}
int main(int argc,char **argv){
    if(argc!=2 && argc!=3){fprintf(stderr,"usage: %s <capture.pcap|-> [report_id]\n",argv[0]);return 2;}
    const char *path=argv[1],*name=argc==3?argv[2]:"capture";
    for(const char *p=name;*p;p++)if(*p=='"' || *p=='\\' || (unsigned char)*p<32){fprintf(stderr,"invalid report identifier\n");return 2;}
    FILE *f=strcmp(path,"-")==0?stdin:fopen(path,"rb");
    if(!f){perror("open PCAP");return 3;}
    Context *ctx=calloc(1,sizeof *ctx);
    if(!ctx){fputs("allocation failed\n",stderr);if(f!=stdin)fclose(f);return 4;}
    ctx->sessions=calloc(SESSION_CAP,sizeof *ctx->sessions);
    if(!ctx->sessions){fputs("session table allocation failed\n",stderr);free(ctx);if(f!=stdin)fclose(f);return 4;}
    uint32_t dlt=0;int rc=scan(f,ctx,&dlt);
    if(f!=stdin)fclose(f);
    if(rc==0)print_report(ctx,name,dlt);
    else fprintf(stderr,"PCAP rejected: code %d\n",rc);
    free(ctx->sessions);free(ctx->sec);free(ctx);
    return rc?1:0;
}
