#ifndef HFX_NDR_TCP_HTTP_H
#define HFX_NDR_TCP_HTTP_H
/* HF-X NDR V11.17: read-only, sorted, bidirectional TCP session/HTTP1 parser.
 * C11 / fixed-size session and pending segment pools. NO sockets or payload execution.
 * PCAP payload remains in an immutable file; pending TCP segments hold offsets only.
 * Trust boundary: capture files are untrusted; malformed/unsupported data is counted.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <stdlib.h>
#include "ndr_frame_pool.h"
#include "ndr_tls_meta.h"
#include "ndr_ioc_owner_span.h"

#define HFX_L7_SESSIONS 1024u
#include "ndr_flow_pool.h"
#include "ndr_dns_meta.h"
#define HFX_L7_HANDSHAKES 8192u
#define HFX_L7_EVENTS 2048u
#define HFX_IP_FRAG_ASMS 128u
#define HFX_IP_FRAG_REFS 64u
#define HFX_L7_WAYS 8u
#define HFX_L7_GAPS 64u
#define HFX_L7_HEADER 8192u
#define HFX_L7_READ 4096u
#define HFX_L7_IDLE_NS UINT64_C(120000000000)
#define HFX_L7_MAX_FUTURE UINT32_C(1048576)

typedef struct {
    uint8_t ipver,src[16],dst[16];uint16_t sport,dport;
    uint32_t seq,ack;uint8_t flags;
    uint64_t payload_offset;uint32_t payload_len;
    bool fragmented,truncated,valid;
    HfxVlanDomain domain;
} HfxTcpFrame;

typedef struct {
    uint64_t offset; uint32_t seq,len; int fd;
} HfxSegmentRef;

enum {HFX_HTTP_HEADERS=0,HFX_HTTP_FIXED=1,HFX_HTTP_CHUNK_SIZE=2,HFX_HTTP_CHUNK_DATA=3,
      HFX_HTTP_CHUNK_CRLF=4,HFX_HTTP_TRAILERS=5,HFX_HTTP_EOF=6,HFX_HTTP_TUNNEL=7,HFX_HTTP_BAD=8};

typedef struct {
    uint8_t state,header[HFX_L7_HEADER];uint32_t used;
    uint64_t remain,body_bytes;
    uint8_t chunk_crlf,kind; /* kind 1 request, 2 response */
    uint32_t messages,malformed,headers_too_large,te_cl_conflict;
    uint32_t last_method,last_status,interim,chunked,event_index;
    bool started,event_active;
} HfxHttpParser;

typedef struct {
    HfxSegmentRef future[HFX_L7_GAPS];uint32_t future_n;
    uint32_t next_seq,initial_syn_seq,fin_seq;bool started,syn_seen,fin_seen,fin_pending,rst_seen,disabled;
    HfxSegmentRef last_delivered;
    uint64_t delivered,retrans,overlap,gaps,conflicts,read_errors;
    HfxHttpParser http;
    HfxTlsDirection tls;
    HfxIocSpanCursor ioc_span;
} HfxTcpDirection;


typedef struct {
    uint64_t session_id,ordinal,request_target_hash,host_hash,body_bytes;
    uint32_t method,status,headers;
    uint8_t direction,kind,chunked,has_content_length;
    uint64_t declared_length;
    HfxVlanDomain domain;
} HfxHttpEvent;
typedef struct {
    bool used,closed,midstream;uint64_t id,first_ns,last_ns;
    HfxSessionKey key;HfxTcpDirection dir[2];
    uint8_t l7_protocol; /* 0 unclassified, 1 HTTP/1.x, 2 TLS */
    uint8_t req_methods[64];uint32_t req_count,resp_count;
} HfxTcpSession;

typedef struct {
    uint64_t packets,tcp_packets,payload_packets,segments,ip_fragments,truncated;
    uint64_t flows_created,flow_reuse,flow_overflows,udp_flows,icmp_flows,other_flows,flow_late,control_only_tcp;
    uint64_t flow_input_packets,flow_input_bytes,flow_accounted_packets,flow_accounted_bytes,flow_overflow_bytes;
    uint64_t handshake_overflow,handshake_admitted,http_event_overflow;
    uint64_t unfinished_tcp_streams,unfinished_http_messages;
    uint64_t frag_completed,frag_incomplete,frag_overflows,frag_conflicts,frag_unsupported;
    uint64_t udp_frag_completed,udp_frag_invalid,udp_frag_payload_bytes,udp_frag_reference_hold,udp_frag_header_skipped;
    uint64_t udp_frag_checksum_valid,udp_frag_checksum_absent,udp_frag_checksum_bad,udp_frag_read_hold;
    uint64_t sessions_created,sessions_closed,sessions_reused,session_evictions,session_overflows;
    uint64_t non_http,requests,responses,paired,interim,chunked,bodies_bytes;
    HfxTlsStats tls;
    HfxDnsStats dns;
    uint64_t malformed,http_ambiguous,headers_too_large,stream_gaps,reference_gaps,retrans,overlaps,
        overlap_conflicts,pending_overflow,read_errors,midstream,tunnels,header_only_skipped,attack_gaps;
} HfxL7Stats;

typedef struct {
    HfxSessionKey key;uint32_t syn_seq[2];uint8_t seen;
    bool used;uint64_t last_ns;
} HfxHandshake;
typedef struct {
    uint64_t file_offset;uint32_t fragment_offset,length;int fd;
} HfxIpFragmentRef;
typedef struct {
    uint8_t ipver,proto,src[16],dst[16];uint32_t id;uint64_t capture_source;
    uint32_t total,ref_count;uint64_t last_ns;
    HfxVlanDomain domain;
    bool used,poisoned,have_last;
    HfxIpFragmentRef refs[HFX_IP_FRAG_REFS];
} HfxIpFragAsm;
#include "ndr_l7_arena.h"
/* Bind once after init, before any session IDs have been issued. Each shard
 * owns a separate sink and catalog. Consumers must wait for owner quiescence
 * and reject a failed observer epoch; SEAL is not an attack permit. */
static inline bool hfx_l7_bind_ioc_span(HfxL7Engine *e,HfxIocSpanSink sink,void *ctx){
    if(!e||!e->arena.base||e->next_session_id||e->ioc_span.sink||!sink)return false;
    e->ioc_span=(HfxIocSpanObserver){sink,ctx,false};return true;
}
static inline void hfx_l7_ioc_hold(HfxL7Engine *e,HfxTcpSession *s,int dir){
    hfx_ioc_span_hold(&e->ioc_span,&s->dir[dir].ioc_span,s->id,(unsigned)dir);
}
static inline void hfx_l7_ioc_seal(HfxL7Engine *e,HfxTcpSession *s,int dir,bool forced){
    HfxTcpDirection *d=&s->dir[dir];
    hfx_ioc_span_seal(&e->ioc_span,&d->ioc_span,s->id,(unsigned)dir,
        forced||s->midstream||d->disabled||d->future_n||d->fin_pending||d->rst_seen);
}

static uint16_t hfx_u16(const uint8_t *p){return (uint16_t)((uint16_t)p[0]*256u+p[1]);}
static uint32_t hfx_u32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint64_t hfx_hash64(uint64_t h,const uint8_t *data,size_t n){for(size_t i=0;i<n;i++){h^=data[i];h*=UINT64_C(1099511628211);}return h;}
static uint64_t hfx_key_hash(const HfxSessionKey *k){
    uint64_t h=hfx_vlan_mix(hfx_hash64(UINT64_C(14695981039346656037),&k->ipver,1),&k->domain);
    for(int i=0;i<2;i++){
        h=hfx_hash64(h,k->ip[i],16);uint8_t p[2]={(uint8_t)(k->port[i]>>8),(uint8_t)k->port[i]};h=hfx_hash64(h,p,2);
    }return h;
}
static void hfx_l7_release_direction(HfxTcpDirection *d){
    for(uint32_t j=0;j<d->future_n;j++)hfx_ref_drop(d->future[j].fd,d->future[j].offset);
    d->future_n=0;
    if(d->last_delivered.len)hfx_ref_drop(d->last_delivered.fd,d->last_delivered.offset);
    d->last_delivered.len=0;
}
static void hfx_l7_release_session(HfxTcpSession *s){
    for(unsigned d=0;d<2;d++)hfx_l7_release_direction(&s->dir[d]);
}
/* As before, init is called once on a fresh engine. */
static bool hfx_l7_init(HfxL7Engine *e){
    if(!e)return false;
    memset(e,0,sizeof *e);
    return hfx_l7_storage_init(e);
}
static void hfx_l7_destroy(HfxL7Engine *e){
    if(!e||!e->arena.base)return;
    HfxTcpSession *sessions=hfx_l7_sessions(e);
    HfxIpFragAsm *fragments=hfx_l7_fragments(e);
    for(unsigned i=0;i<HFX_L7_SESSIONS;i++)if(sessions[i].used){
        for(int dir=0;dir<2;dir++)hfx_l7_ioc_seal(e,&sessions[i],dir,true);
        hfx_l7_release_session(&sessions[i]);
    }
    for(unsigned i=0;i<HFX_IP_FRAG_ASMS;i++)if(fragments[i].used)
        for(unsigned j=0;j<fragments[i].ref_count;j++)
            hfx_ref_drop(fragments[i].refs[j].fd,fragments[i].refs[j].file_offset);
    hfx_l7_storage_end(e);
}
static int hfx_endpoint_cmp(uint8_t ver,const uint8_t a[16],uint16_t ap,const uint8_t b[16],uint16_t bp){
    size_t n=ver==4?4u:16u;int c=memcmp(a,b,n);return c?c:((ap>bp)-(ap<bp));
}
static int hfx_key_dir(const HfxTcpFrame *p,HfxSessionKey *k){
    int flip=hfx_endpoint_cmp(p->ipver,p->src,p->sport,p->dst,p->dport)>0;
    memset(k,0,sizeof *k);k->ipver=p->ipver;k->domain=p->domain;
    memcpy(k->ip[flip],p->src,16);memcpy(k->ip[1-flip],p->dst,16);
    k->port[flip]=p->sport;k->port[1-flip]=p->dport;
    return flip;
}
/* Generic sorted-session splitter. This is separate from TCP stream state:
 * one protocol+canonical endpoint tuple is a flow; TCP connection incarnations
 * are split additionally by SYN/ISN and FIN/RST in hfx_l7_session(). */
static void hfx_l7_flow(HfxL7Engine *e,uint8_t version,uint8_t protocol,
                        const uint8_t src[16],uint16_t sport,const uint8_t dst[16],uint16_t dport,
                        uint64_t stamp,uint32_t wire,const HfxVlanDomain *domain){
    if(version!=4&&version!=6)return;
    HfxTcpFrame p={0};p.ipver=version;memcpy(p.src,src,16);memcpy(p.dst,dst,16);
    p.sport=sport;p.dport=dport;p.domain=*domain;
    HfxSessionKey key;int dir=hfx_key_dir(&p,&key);
    uint64_t h=hfx_key_hash(&key);h=hfx_hash64(h,&protocol,1);
    e->stats.flow_input_packets++;e->stats.flow_input_bytes+=wire;
    HfxFlowResult r=hfx_flow_put(hfx_l7_flows(e),&e->next_flow_id,&key,protocol,h,(unsigned)dir,stamp,wire);
    if(r==HFX_FLOW_FULL){e->stats.flow_overflows++;e->stats.flow_overflow_bytes+=wire;return;}
    e->stats.flow_accounted_packets++;e->stats.flow_accounted_bytes+=wire;
    if(r==HFX_FLOW_LATE){e->stats.flow_late++;return;}
    if(r==HFX_FLOW_HIT)return;
    if(r==HFX_FLOW_REUSE)e->stats.flow_reuse++;
    e->stats.flows_created++;
    if(protocol==17)e->stats.udp_flows++;
    else if(protocol!=6){if(protocol==1||protocol==58)e->stats.icmp_flows++;else e->stats.other_flows++;}
}
/* Parse exact TCP payload offset (supports DLT Ethernet/VLAN/SLL/SLL2/raw IPv4/IPv6).
 * Fragmented IP packets are intentionally NOT passed to TCP reassembly until
 * a separate, bounded IP fragment assembler is integrated. Missing data HOLD.
 */
static HfxTcpFrame hfx_l7_tcp_frame(int fd,uint64_t file_off,uint32_t caplen,uint32_t dlt){
    HfxTcpFrame out={0};uint8_t b[512];size_t n=caplen<sizeof b?caplen:sizeof b;
    if(hfx_ref_pread(fd,b,n,(off_t)file_off)!=(ssize_t)n){out.truncated=true;return out;}
    HfxVlanView v=hfx_vlan_parse(b,n,dlt,NULL);
    if(v.status!=HFX_VLAN_OK){out.truncated=v.status==HFX_VLAN_SHORT;return out;}
    size_t off=v.l3;out.domain=v.domain;
    size_t transport=0,logical_end=caplen;uint8_t proto=0;
    if((b[off]>>4)==4){
        if(off+20>n){out.truncated=true;return out;}
        size_t ihl=(size_t)(b[off]&15u)*4u;uint16_t total=hfx_u16(b+off+2);
        if(ihl<20||ihl>60||total<ihl||off+ihl>n){out.truncated=true;return out;}
        uint16_t frag=hfx_u16(b+off+6);if(frag&0x3fffu){out.fragmented=true;return out;}
        out.ipver=4;memcpy(out.src,b+off+12,4);memcpy(out.dst,b+off+16,4);
        proto=b[off+9];transport=off+ihl;
        if(off+(uint64_t)total>caplen){out.truncated=true;return out;}
        if(off+total<logical_end)logical_end=off+total;
    }else if((b[off]>>4)==6){
        if(off+40>n){out.truncated=true;return out;}
        out.ipver=6;memcpy(out.src,b+off+8,16);memcpy(out.dst,b+off+24,16);
        uint32_t declared=hfx_u16(b+off+4);if(!declared)return out;
        if(off+40u+declared>caplen){out.truncated=true;return out;}
        if(off+40u+declared<logical_end)logical_end=off+40u+declared;
        proto=b[off+6];transport=off+40;
        for(int i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            if(transport+2>n||transport+2>logical_end){out.truncated=true;return out;}
            uint8_t nxt=b[transport];size_t ext=0;
            if(proto==44){out.fragmented=true;return out;}
            if(proto==51)ext=((size_t)b[transport+1]+2u)*4u;
            else ext=((size_t)b[transport+1]+1u)*8u;
            if(ext<8||transport+ext>logical_end||transport+ext>n){out.truncated=true;return out;}
            transport+=ext;proto=nxt;
        }
    }else return out;
    if(proto!=6)return out;
    if(transport+20>n||transport+20>logical_end){out.truncated=true;return out;}
    size_t thl=(size_t)(b[transport+12]>>4)*4u;
    if(thl<20||transport+thl>logical_end||transport+thl>n){out.truncated=true;return out;}
    out.sport=hfx_u16(b+transport);out.dport=hfx_u16(b+transport+2);
    out.seq=hfx_u32(b+transport+4);out.ack=hfx_u32(b+transport+8);out.flags=b[transport+13];
    out.payload_offset=file_off+transport+thl;out.payload_len=(uint32_t)(logical_end-(transport+thl));
    if(out.payload_offset+out.payload_len>file_off+(uint64_t)caplen){out.truncated=true;return out;}
    out.valid=true;return out;
}
static bool hfx_ascii_case_eq(const uint8_t *p,size_t n,const char *s){
    size_t len=strlen(s);if(n!=len)return false;
    for(size_t i=0;i<n;i++)if(tolower((unsigned char)p[i])!=(unsigned char)tolower((unsigned char)s[i]))return false;
    return true;
}
static size_t hfx_find_crlf(const uint8_t *p,size_t n){for(size_t i=1;i<n;i++)if(p[i-1]=='\r'&&p[i]=='\n')return i-1;return SIZE_MAX;}
static bool hfx_digits_u64(const uint8_t *p,size_t n,uint64_t *v){
    if(!n)return false;
    uint64_t a=0;
    for(size_t i=0;i<n;i++){if(p[i]<'0'||p[i]>'9'||a>(UINT64_MAX-(p[i]-'0'))/10u)return false;a=a*10u+(p[i]-'0');}
    *v=a;return true;
}
static unsigned hfx_http_method(const uint8_t *p,size_t n){
    const char *names[]={"GET","HEAD","POST","PUT","DELETE","OPTIONS","PATCH","CONNECT","TRACE"};
    for(unsigned i=0;i<9;i++)if(hfx_ascii_case_eq(p,n,names[i]))return i+1;
    if(n==0||n>32)return 0;
    for(size_t i=0;i<n;i++)if(!(p[i]>='A'&&p[i]<='Z'))return 0;
    return 10; /* valid extension method token, e.g. PROPFIND */
}
static void hfx_http_bad(HfxHttpParser *p,HfxL7Stats *s){p->malformed++;s->malformed++;p->state=HFX_HTTP_BAD;}
static bool hfx_http_headers_complete(HfxL7Engine *e,HfxHttpParser *p,HfxTcpSession *sess,HfxL7Stats *stats,int dir){
    size_t n=p->used;if(n<4||memcmp(p->header+n-4,"\r\n\r\n",4))return false;
    size_t first=hfx_find_crlf(p->header,n);if(first==SIZE_MAX){hfx_http_bad(p,stats);return true;}
    uint8_t *b=p->header;bool response=first>=9&&memcmp(b,"HTTP/1.",7)==0;
    unsigned method=0,status=0;
    if(response){if(first<12||b[7]<'0'||b[7]>'9'||b[8]!=' '||b[9]<'0'||b[9]>'9'||b[10]<'0'||b[10]>'9'||b[11]<'0'||b[11]>'9'){hfx_http_bad(p,stats);return true;}
        status=(unsigned)(b[9]-'0')*100u+(unsigned)(b[10]-'0')*10u+(unsigned)(b[11]-'0');
    }else{
        size_t sep=0;while(sep<first&&b[sep]!=' ')sep++;
        method=hfx_http_method(b,sep);
        if(!method||sep>=first||first<sep+11||memcmp(b+first-8,"HTTP/1.",7)!=0||
           b[first-1]<'0'||b[first-1]>'9'){hfx_http_bad(p,stats);return true;}
    }
    uint64_t target_hash=0,host_hash=0;unsigned header_count=0;
    if(!response){
        size_t t=0;while(t<first&&b[t]!=' ')t++;
        size_t begin=t+1,end=begin;while(end<first&&b[end]!=' ')end++;
        if(end<=begin){hfx_http_bad(p,stats);return true;}
        target_hash=hfx_hash64(UINT64_C(14695981039346656037),b+begin,end-begin);
    }
    bool have_cl=false,te=false,chunk=false,conflict=false,have_host=false;uint64_t cl=0;
    size_t pos=first+2;
    while(pos+2<=n-2){
        size_t line=hfx_find_crlf(b+pos,n-pos);
        if(line==SIZE_MAX){hfx_http_bad(p,stats);return true;}
        if(!line)break;
        size_t colon=0;while(colon<line&&b[pos+colon]!=':')colon++;
        if(colon==line){hfx_http_bad(p,stats);return true;}
        /* Reject whitespace and controls in header field names. */
        for(size_t h=0;h<colon;h++){
            uint8_t c=b[pos+h];
            if(c<=32u||c>=127u||c==':'){hfx_http_bad(p,stats);return true;}
        }
        header_count++;
        size_t a=colon+1,bb=line;
        while(a<bb&&(b[pos+a]==' '||b[pos+a]=='\t'))a++;
        while(bb>a&&(b[pos+bb-1]==' '||b[pos+bb-1]=='\t'))bb--;
        if(hfx_ascii_case_eq(b+pos,colon,"host")){
            if(have_host)conflict=true;
            have_host=true;
            host_hash=hfx_hash64(UINT64_C(14695981039346656037),b+pos+a,bb-a);
        }
        if(hfx_ascii_case_eq(b+pos,colon,"content-length")){
            uint64_t val=0;if(!hfx_digits_u64(b+pos+a,bb-a,&val)){hfx_http_bad(p,stats);return true;}
            if(have_cl&&val!=cl)conflict=true;
            cl=val;have_cl=true;
        }else if(hfx_ascii_case_eq(b+pos,colon,"transfer-encoding")){
            te=true;
            /* RFC requires the final transfer coding to be chunked. Reject others. */
            size_t last=a;for(size_t i=a;i<bb;i++)if(b[pos+i]==',')last=i+1;
            while(last<bb&&(b[pos+last]==' '||b[pos+last]=='\t'))last++;
            chunk=hfx_ascii_case_eq(b+pos+last,bb-last,"chunked");
        }
        pos+=line+2;
    }
    if((te&&have_cl)||conflict||(te&&!chunk)){
        p->te_cl_conflict++;stats->http_ambiguous++;hfx_http_bad(p,stats);return true;
    }
    p->kind=(uint8_t)(response?2:1);p->last_method=method;p->last_status=status;
    bool interim=response && status>=100 && status<200 && status!=101;
    if(!interim){p->messages++;if(response){stats->responses++;sess->resp_count++;}else{
        stats->requests++;sess->req_methods[sess->req_count%64u]=(uint8_t)method;sess->req_count++;
    }}else{stats->interim++;p->interim++;}
    /* Record pairs only on completed final response headers. A response to a
     * HEAD request has no HTTP body even if Content-Length is present. */
    unsigned counterpart=0;
    if(response&&!interim&&sess->resp_count<=sess->req_count){
        counterpart=sess->req_methods[(sess->resp_count-1u)%64u];stats->paired++;
    }
    p->event_active=false;
    if(!interim){
        uint32_t ix=0;HfxHttpEvent *evt=hfx_l7_event_reserve(e,&ix);
        if(evt){
            *evt=(HfxHttpEvent){.session_id=sess->id,.domain=sess->key.domain,.ordinal=(uint64_t)(response?sess->resp_count:sess->req_count),
              .request_target_hash=target_hash,.host_hash=host_hash,
              .method=method,.status=status,.headers=header_count,
              .direction=(uint8_t)dir,.kind=(uint8_t)(response?2:1),
              .chunked=(uint8_t)chunk,.has_content_length=(uint8_t)have_cl,.declared_length=cl};
            p->event_index=ix;p->event_active=true;
        }else stats->http_event_overflow++;
    }
    p->used=0;p->remain=0;
    if((response && status==101)||(response&&status/100==2&&counterpart==8)){
        p->state=HFX_HTTP_TUNNEL;sess->dir[1-dir].http.state=HFX_HTTP_TUNNEL;stats->tunnels++;return true;
    }
    if(response && (interim||status==204||status==304||counterpart==2)){
        p->state=HFX_HTTP_HEADERS;return true;
    }
    if(chunk){p->chunked++;stats->chunked++;p->state=HFX_HTTP_CHUNK_SIZE;return true;}
    if(have_cl){p->remain=cl;p->state=cl?HFX_HTTP_FIXED:HFX_HTTP_HEADERS;return true;}
    /* Request without framing has no body. Response without framing is delimited
     * by connection close: do NOT accidentally parse its body as a new response. */
    p->state=response?HFX_HTTP_EOF:HFX_HTTP_HEADERS;return true;
}
static void hfx_http_feed(HfxL7Engine *e,HfxTcpSession *sess,int dir,const uint8_t *p,size_t n,HfxL7Stats *stats){
    HfxHttpParser *h=&sess->dir[dir].http;size_t i=0;
    while(i<n){
        if(h->state==HFX_HTTP_TUNNEL||h->state==HFX_HTTP_BAD)return;
        if(h->state==HFX_HTTP_FIXED||h->state==HFX_HTTP_CHUNK_DATA||h->state==HFX_HTTP_EOF){
            size_t take=n-i;if(h->state!=HFX_HTTP_EOF && (uint64_t)take>h->remain)take=(size_t)h->remain;
            if(h->event_active&&!hfx_l7_event_body(e,h->event_index,sess->id,(unsigned)dir,take)){hfx_http_bad(h,stats);return;}
            h->body_bytes+=take;stats->bodies_bytes+=take;
            i+=take;
            if(h->state==HFX_HTTP_EOF)continue;
            h->remain-=take;
            if(!h->remain){if(h->state==HFX_HTTP_FIXED)h->state=HFX_HTTP_HEADERS;
                else {h->state=HFX_HTTP_CHUNK_CRLF;h->chunk_crlf=0;}}
            continue;
        }
        if(h->state==HFX_HTTP_CHUNK_CRLF){
            uint8_t expected=h->chunk_crlf?'\n':'\r';
            if(p[i++]!=expected){hfx_http_bad(h,stats);return;}
            if(++h->chunk_crlf==2){h->chunk_crlf=0;h->state=HFX_HTTP_CHUNK_SIZE;}continue;
        }
        if(h->used>=HFX_L7_HEADER){h->headers_too_large++;stats->headers_too_large++;hfx_http_bad(h,stats);return;}
        h->header[h->used++]=p[i++];
        if(h->state==HFX_HTTP_CHUNK_SIZE){
            if(h->used>=2&&h->header[h->used-2]=='\r'&&h->header[h->used-1]=='\n'){
                uint64_t size=0;size_t lim=h->used-2;size_t k=0;
                for(;k<lim&&h->header[k]!=';';k++){
                    uint8_t c=h->header[k];unsigned v=(c>='0'&&c<='9')?(unsigned)(c-'0'):
                        (c>='a'&&c<='f')?(unsigned)(c-'a')+10u:(c>='A'&&c<='F')?(unsigned)(c-'A')+10u:16u;
                    if(v==16u||size>(UINT64_MAX-v)/16u){hfx_http_bad(h,stats);return;}
                    size=size*16u+v;
                }
                if(!k){hfx_http_bad(h,stats);return;}
                h->used=0;h->remain=size;
                h->state=size?HFX_HTTP_CHUNK_DATA:HFX_HTTP_TRAILERS;
            }
        }else if(h->state==HFX_HTTP_TRAILERS){
            if((h->used==2&&memcmp(h->header,"\r\n",2)==0)||
                (h->used>=4&&memcmp(h->header+h->used-4,"\r\n\r\n",4)==0)){
                h->used=0;h->state=HFX_HTTP_HEADERS;
            }
        }else if(h->state==HFX_HTTP_HEADERS){
            if(h->used==1 && !((p[i-1]>='A'&&p[i-1]<='Z')||p[i-1]=='H')){
                stats->non_http++;h->state=HFX_HTTP_BAD;return;
            }
            if(h->used>=4&&memcmp(h->header+h->used-4,"\r\n\r\n",4)==0)
                (void)hfx_http_headers_complete(e,h,sess,stats,dir);
        }
    }
}
/* Compare only present, bounded file-backed overlap spans; any differing
 * retransmission quarantines L7 rather than adopting an ambiguous byte stream. */
static bool hfx_compare_refs(HfxSegmentRef first,HfxSegmentRef second,
                             uint32_t first_skip,uint32_t second_skip,uint32_t length){
    uint8_t a[1024],b[1024];uint32_t cur=0;
    while(cur<length){size_t n=length-cur;if(n>sizeof a)n=sizeof a;
        if(hfx_ref_pread(first.fd,a,n,(off_t)(first.offset+first_skip+cur))!=(ssize_t)n||
           hfx_ref_pread(second.fd,b,n,(off_t)(second.offset+second_skip+cur))!=(ssize_t)n)return false;
        if(memcmp(a,b,n))return false;
        cur+=(uint32_t)n;
    }
    return true;
}
static int hfx_pending_conflict(HfxTcpDirection *d,HfxSegmentRef newer,HfxL7Stats *stats){
    for(uint32_t i=0;i<d->future_n;i++){
        HfxSegmentRef old=d->future[i];
        int32_t shift=(int32_t)(newer.seq-old.seq);
        uint32_t os=shift>0?(uint32_t)shift:0;
        uint32_t ns=shift<0?(uint32_t)(-((int64_t)shift)):0;
        if(os>=old.len||ns>=newer.len)continue;
        uint32_t length=old.len-os;if(length>newer.len-ns)length=newer.len-ns;
        stats->overlaps++;d->overlap++;
        if(!hfx_compare_refs(old,newer,os,ns,length)){
            stats->overlap_conflicts++;d->conflicts++;return 2;
        }
        /* Duplicate future refs consume memory unnecessarily. The caller
         * can suppress exact duplicate refs; partial overlaps HOLD. */
        if(shift==0&&old.len==newer.len){stats->retrans++;d->retrans++;return 1;}
        stats->pending_overflow++;return 2;
    }
    return 0;
}
static bool hfx_read_payload(HfxL7Engine *e,HfxTcpSession *s,int dir,HfxSegmentRef ref,uint32_t start,uint32_t bytes,HfxL7Stats *stats){
    uint8_t buf[HFX_L7_READ];uint32_t cursor=0;
    while(cursor<bytes){size_t take=bytes-cursor;if(take>sizeof buf)take=sizeof buf;
        ssize_t got=hfx_ref_pread(ref.fd,buf,take,(off_t)(ref.offset+(uint64_t)start+cursor));
        if(got!=(ssize_t)take){stats->read_errors++;s->dir[dir].read_errors++;return false;}
        if(!s->l7_protocol){
            s->l7_protocol=(buf[0]==0x16u||buf[0]==0x17u)?2u:1u;
            if(s->l7_protocol==2u){
                /* Classification belongs to the whole bidirectional incarnation. */
                s->dir[0].http.state=HFX_HTTP_BAD;
                s->dir[1].http.state=HFX_HTTP_BAD;
            }
        }
        if(s->l7_protocol==2u)hfx_tls_feed(&s->dir[dir].tls,&stats->tls,buf,take);
        else hfx_http_feed(e,s,dir,buf,take,stats);
        cursor+=(uint32_t)take;
    }
    return true;
}
/* Relative seq comparisons valid within a bounded 1 MiB reorder horizon. */
static int32_t hfx_seq_delta(uint32_t a,uint32_t b){return (int32_t)(a-b);}
static void hfx_tcp_deliver(HfxL7Engine *e,HfxTcpSession *s,int dir,HfxSegmentRef ref,HfxL7Stats *stats){
    HfxTcpDirection *d=&s->dir[dir];int32_t delta=hfx_seq_delta(ref.seq,d->next_seq);
    if(delta>=0){if(delta!=0)return;}
    else{
        uint32_t skip=(uint32_t)(-((int64_t)delta));
        if(e->ioc_span.sink&&!hfx_ioc_span_overlap_proven(skip,d->last_delivered.seq,d->last_delivered.len,d->next_seq))
            hfx_l7_ioc_hold(e,s,dir);
        if(d->last_delivered.len){
            HfxSegmentRef old=d->last_delivered;
            int32_t shift=hfx_seq_delta(ref.seq,old.seq);
            uint32_t os=shift>0?(uint32_t)shift:0;
            uint32_t ns=shift<0?(uint32_t)(-((int64_t)shift)):0;
            if(os<old.len && ns<ref.len){
                uint32_t n=old.len-os;if(n>ref.len-ns)n=ref.len-ns;
                if(!hfx_compare_refs(old,ref,os,ns,n)){
                    stats->overlap_conflicts++;d->conflicts++;d->disabled=true;hfx_l7_ioc_hold(e,s,dir);return;
                }
            }
        }
        if(skip>=ref.len){stats->retrans++;d->retrans++;return;}
        stats->overlaps++;d->overlap++;ref.seq+=skip;ref.offset+=skip;ref.len-=skip;
    }
    const uint64_t before=d->delivered;
    if(hfx_read_payload(e,s,dir,ref,0,ref.len,stats)){
        d->next_seq+=ref.len;d->delivered+=ref.len;
        if(hfx_ref_hold(ref.fd,ref.offset)){
            /* Exact trimmed range, only after complete delivery and successful
             * retention. The sink must synchronously map or retain the ref. */
            if(s->midstream||d->disabled)hfx_l7_ioc_hold(e,s,dir);
            hfx_ioc_span_selected(&e->ioc_span,&d->ioc_span,s->id,(unsigned)dir,
                before,ref.seq,ref.fd,ref.offset,ref.len);
            if(d->last_delivered.len)hfx_ref_drop(d->last_delivered.fd,d->last_delivered.offset);
            d->last_delivered=ref;
        }else{d->disabled=true;stats->read_errors++;hfx_l7_ioc_hold(e,s,dir);}
    }
    else {d->disabled=true;hfx_l7_ioc_hold(e,s,dir);}
}
static void hfx_tcp_flush(HfxL7Engine *e,HfxTcpSession *s,int dir,HfxL7Stats *stats){
    HfxTcpDirection *d=&s->dir[dir];
    for(;;){int best=-1;uint32_t dist=UINT32_MAX;
        for(uint32_t i=0;i<d->future_n;i++){
            int32_t delta=hfx_seq_delta(d->future[i].seq,d->next_seq);
            if(delta<=0){best=(int)i;break;}
            if((uint32_t)delta<dist){dist=(uint32_t)delta;}
        }
        if(best<0)break;
        HfxSegmentRef seg=d->future[best];d->future[best]=d->future[--d->future_n];
        hfx_tcp_deliver(e,s,dir,seg,stats);hfx_ref_drop(seg.fd,seg.offset);if(d->disabled)break;
    }
}
static void hfx_l7_maybe_fin(HfxTcpSession *s,int dir){
    HfxTcpDirection *d=&s->dir[dir];
    if(d->fin_pending && d->next_seq==d->fin_seq){
        d->fin_pending=false;d->fin_seen=true;d->next_seq++;
    }
}
static void hfx_l7_finish(HfxL7Engine *e,HfxTcpSession *s){
    if(!s->closed){
        for(int dir=0;dir<2;dir++)hfx_l7_ioc_seal(e,s,dir,false);
        s->closed=true;e->stats.sessions_closed++;hfx_l7_release_session(s);
    }
}
static HfxTcpSession *hfx_l7_session(HfxL7Engine *e,const HfxSessionKey *key,uint64_t stamp,bool syn,uint32_t seq,int dir){
    uint64_t h=hfx_key_hash(key);size_t start=(size_t)(h%(HFX_L7_SESSIONS/HFX_L7_WAYS))*HFX_L7_WAYS;
    HfxTcpSession *match=NULL,*free_slot=NULL,*old=NULL;
    for(unsigned i=0;i<HFX_L7_WAYS;i++){
        HfxTcpSession *s=&hfx_l7_sessions(e)[start+i];
        if(s->used&&hfx_session_key_equal(&s->key,key))match=s;
        if(!s->used&&!free_slot)free_slot=s;
        if(s->used && (!old||s->last_ns<old->last_ns))old=s;
    }
    if(match){
        bool expired=stamp>=match->last_ns && stamp-match->last_ns>HFX_L7_IDLE_NS;
        /* A new initial SYN with a different ISN divides reused 5-tuples.
         * Retransmission of the original SYN stays in the same session. */
        bool new_incarnation=false;
        if(syn){
            if(match->dir[dir].syn_seen && match->dir[dir].initial_syn_seq!=seq)
                new_incarnation=true;
            if(match->midstream && !match->dir[0].syn_seen && !match->dir[1].syn_seen)
                new_incarnation=true;
        }
        if(!expired && !match->closed && !new_incarnation)return match;
        if(match->closed || expired || new_incarnation){hfx_l7_finish(e,match);free_slot=match;e->stats.sessions_reused++;}
    }
    if(!free_slot && old && stamp>=old->last_ns && stamp-old->last_ns>HFX_L7_IDLE_NS){
        hfx_l7_finish(e,old);free_slot=old;e->stats.session_evictions++;
    }
    if(!free_slot||e->next_session_id==UINT64_MAX){e->stats.session_overflows++;return NULL;}
    if(free_slot->used)hfx_l7_release_session(free_slot);
    memset(free_slot,0,sizeof *free_slot);free_slot->used=true;free_slot->key=*key;
    free_slot->id=++e->next_session_id;free_slot->first_ns=free_slot->last_ns=stamp;
    e->stats.sessions_created++;return free_slot;
}
static void hfx_l7_reference_gap(HfxL7Engine *e,uint8_t version,const uint8_t src[16],uint16_t sport,
                               const uint8_t dst[16],uint16_t dport,bool attack,const HfxVlanDomain *domain){
    if(!attack)e->stats.reference_gaps++;
    HfxTcpFrame p={0};p.ipver=version;memcpy(p.src,src,16);memcpy(p.dst,dst,16);p.sport=sport;p.dport=dport;p.domain=*domain;
    HfxSessionKey k;int dir=hfx_key_dir(&p,&k);
    uint64_t h=hfx_key_hash(&k);size_t start=(size_t)(h%(HFX_L7_SESSIONS/HFX_L7_WAYS))*HFX_L7_WAYS;
    for(unsigned i=0;i<HFX_L7_WAYS;i++){
        HfxTcpSession *s=&hfx_l7_sessions(e)[start+i];
        if(s->used&&!s->closed&&hfx_session_key_equal(&s->key,&k)){
            s->dir[dir].disabled=true;s->dir[dir].http.state=HFX_HTTP_BAD;
            hfx_l7_ioc_hold(e,s,dir);
            hfx_l7_release_direction(&s->dir[dir]);
            if(attack)e->stats.attack_gaps++;
            return;
        }
    }
}
static void hfx_l7_attack_gap(HfxL7Engine *e,uint8_t version,const uint8_t src[16],uint16_t sport,
                               const uint8_t dst[16],uint16_t dport,const HfxVlanDomain *domain){
    hfx_l7_reference_gap(e,version,src,sport,dst,dport,true,domain);
}
static HfxHandshake *hfx_handshake_find(HfxL7Engine *e,const HfxSessionKey *key){
    size_t start=(size_t)(hfx_key_hash(key)%(HFX_L7_HANDSHAKES/HFX_L7_WAYS))*HFX_L7_WAYS;
    for(unsigned i=0;i<HFX_L7_WAYS;i++){
        HfxHandshake *v=&hfx_l7_handshakes(e)[start+i];
        if(v->used&&hfx_session_key_equal(&v->key,key))return v;
    }
    return NULL;
}
static void hfx_handshake_observe(HfxL7Engine *e,const HfxSessionKey *key,int dir,
                                  uint32_t seq,uint64_t now){
    HfxHandshake *v=hfx_handshake_find(e,key);
    if(!v){
        size_t start=(size_t)(hfx_key_hash(key)%(HFX_L7_HANDSHAKES/HFX_L7_WAYS))*HFX_L7_WAYS;
        HfxHandshake *vacant=NULL,*old=NULL;
        for(unsigned i=0;i<HFX_L7_WAYS;i++){
            HfxHandshake *a=&hfx_l7_handshakes(e)[start+i];
            if(!a->used){vacant=a;break;}
            if(!old||a->last_ns<old->last_ns)old=a;
        }
        if(!vacant && old && now>=old->last_ns && now-old->last_ns>HFX_L7_IDLE_NS)vacant=old;
        if(!vacant){e->stats.handshake_overflow++;return;}
        v=vacant;memset(v,0,sizeof *v);v->used=true;v->key=*key;e->stats.handshake_admitted++;
    }
    if(now<v->last_ns)return; /* stale, ordered evidence must not roll identity back */
    if(now-v->last_ns>HFX_L7_IDLE_NS)v->seen=0;
    v->last_ns=now;v->seen|=(uint8_t)(1u<<dir);v->syn_seq[dir]=seq;
}
static HfxTcpSession *hfx_l7_find(HfxL7Engine *e,const HfxSessionKey *key){
    uint64_t h=hfx_key_hash(key);size_t start=(size_t)(h%(HFX_L7_SESSIONS/HFX_L7_WAYS))*HFX_L7_WAYS;
    for(unsigned i=0;i<HFX_L7_WAYS;i++){
        HfxTcpSession *s=&hfx_l7_sessions(e)[start+i];
        if(s->used&&hfx_session_key_equal(&s->key,key))return s;
    }
    return NULL;
}
static void hfx_l7_accept_tcp(HfxL7Engine *e,HfxTcpFrame p,int fd,uint64_t stamp){
    HfxSessionKey key;int dir=hfx_key_dir(&p,&key);
    HfxTcpSession *existing=hfx_l7_find(e,&key);
    /* Do not allocate 16 KiB HTTP parser state for every spoofed SYN or
     * reflection SYN/ACK. They remain target/flow-counter evidence, not L7.
     * Only a payload-bearing packet or an already-known session requires a
     * reassembly object. */
    if((p.flags&2u) && !p.payload_len)
        hfx_handshake_observe(e,&key,dir,p.seq,stamp);
    if(!p.payload_len && !existing){e->stats.control_only_tcp++;return;}
    HfxTcpSession *s=hfx_l7_session(e,&key,stamp,(p.flags&2u)!=0,p.seq,dir);if(!s)return;
    if(!s->dir[0].started && !s->dir[1].started){
        HfxHandshake *hs=hfx_handshake_find(e,&key);
        if(hs && stamp>=hs->last_ns && stamp-hs->last_ns<=HFX_L7_IDLE_NS){
            for(int i=0;i<2;i++)if(hs->seen&(1u<<i)){
                s->dir[i].syn_seen=true;s->dir[i].initial_syn_seq=hs->syn_seq[i];
                s->dir[i].started=true;s->dir[i].next_seq=hs->syn_seq[i]+1u;
            }
        }
    }
    s->last_ns=stamp;
    HfxTcpDirection *d=&s->dir[dir];
    if(p.flags&4u){d->rst_seen=true;hfx_l7_finish(e,s);return;}
    bool syn=(p.flags&2u)!=0;
    if(syn && !d->syn_seen){d->syn_seen=true;d->initial_syn_seq=p.seq;}
    if(!d->started){d->started=true;d->next_seq=p.seq+(syn?1u:0u);
        if(!syn){s->midstream=true;e->stats.midstream++;}}
    if(p.flags&1u){d->fin_pending=true;d->fin_seq=p.seq+(syn?1u:0u)+p.payload_len;}
    if(!p.payload_len){hfx_l7_maybe_fin(s,dir);
        if(d->fin_seen&&s->dir[1-dir].fin_seen)hfx_l7_finish(e,s);
        return;}
    if(d->disabled)return;
    if(p.fragmented)hfx_l7_ioc_hold(e,s,dir); /* fragment provenance HOLD until catalog can resolve pieces */
    e->stats.payload_packets++;
    HfxSegmentRef ref={.offset=p.payload_offset,.len=p.payload_len,.seq=p.seq+(syn?1u:0u),.fd=fd};
    int32_t delta=hfx_seq_delta(ref.seq,d->next_seq);
    if(delta>0){
        if((uint32_t)delta>HFX_L7_MAX_FUTURE||d->future_n>=HFX_L7_GAPS){e->stats.pending_overflow++;d->disabled=true;hfx_l7_ioc_hold(e,s,dir);return;}
        int pending=hfx_pending_conflict(d,ref,&e->stats);
        if(pending==1)return;
        if(pending==2){d->disabled=true;hfx_l7_ioc_hold(e,s,dir);return;}
        if(!hfx_ref_hold(ref.fd,ref.offset)){e->stats.read_errors++;d->disabled=true;hfx_l7_ioc_hold(e,s,dir);return;}
        d->future[d->future_n++]=ref;d->gaps++;e->stats.stream_gaps++;return;
    }
    hfx_tcp_deliver(e,s,dir,ref,&e->stats);hfx_tcp_flush(e,s,dir,&e->stats);
    hfx_l7_maybe_fin(s,dir);
    if(d->fin_seen&&s->dir[1-dir].fin_seen)hfx_l7_finish(e,s);
}
static void hfx_l7_stream_finish(HfxL7Engine *e){
    if(hfx_l7_dns(e))hfx_dns_finish(hfx_l7_dns(e),&e->stats.dns);
    for(unsigned i=0;i<HFX_L7_SESSIONS;i++){
        HfxTcpSession *s=&hfx_l7_sessions(e)[i];if(!s->used)continue;
        for(int dir=0;dir<2;dir++){
            HfxTcpDirection *d=&s->dir[dir];
            hfx_l7_ioc_seal(e,s,dir,false);
            if(d->future_n||d->fin_pending||d->disabled)e->stats.unfinished_tcp_streams++;
            if(s->l7_protocol==2u)hfx_tls_finish(&d->tls,&e->stats.tls);
            if(d->http.used || d->http.state==HFX_HTTP_FIXED || d->http.state==HFX_HTTP_CHUNK_SIZE ||
               d->http.state==HFX_HTTP_CHUNK_DATA || d->http.state==HFX_HTTP_CHUNK_CRLF ||
               d->http.state==HFX_HTTP_TRAILERS)e->stats.unfinished_http_messages++;
        }
    }
}
#include "ndr_ip_frag.h"
static void hfx_l7_packet(HfxL7Engine *e,int fd,uint64_t frame_off,uint32_t caplen,uint32_t dlt,
                          uint64_t stamp,bool header_only,uint64_t capture_source,const HfxVlanDomain *domain){
    e->stats.packets++;
    if(header_only){e->stats.header_only_skipped++;return;}
    HfxTcpFrame p=hfx_l7_tcp_frame(fd,frame_off,caplen,dlt);
    p.domain=*domain;
    if(p.fragmented){
        e->stats.ip_fragments++;
        hfx_ip_frag_observe(e,fd,frame_off,caplen,dlt,stamp,capture_source,domain);
        return;
    }
    if(p.truncated){e->stats.truncated++;return;}
    if(!p.valid)return;
    e->stats.tcp_packets++;
    hfx_l7_accept_tcp(e,p,fd,stamp);
}

#endif
