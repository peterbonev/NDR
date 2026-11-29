/* HF-X NDR V11.6 reference: C11/POSIX lock-free slot pools, no FIFO queues.
 * Data plane only: raw AF_PACKET sniffing OR offline PCAP input, never replay.
 * Concurrent ingress, per-shard time sorting, per-shard analysis, two watermarks.
 * This is a reference prototype, NOT a qualified production fast-path detector.
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdatomic.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#ifdef __linux__
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/sockios.h>
#endif

#define MAX_CAPTURES 8u
#define MAX_SHARDS 4u
#define TRACKS 2u
#define MAX_BATCH 1024u
#define MAX_FRAME 16777216u
#define PREFIX 256u
#define ID_SAMPLE 3u
#define CAP_FREE 0u
#define CAP_WRITING 1u
#define CAP_LIVE 2u
#define BATCH_FREE 0u
#define BATCH_WRITING 1u
#define BATCH_READY 2u
#define BATCH_ANALYZING 3u

typedef struct {
    uint64_t receive_realtime_ns; /* local machine UTC at receipt */
    uint64_t receive_monotonic_ns;/* local monotonic for ordering & delays */
    uint64_t original_capture_ns; /* PCAP-sourced, not used as live ID */
    uint64_t event_order_ns; /* live receive monotonic OR offline original capture */
    uint64_t sequence;            /* collision breaker across identical tuples/timestamps */
    uint16_t source_capture;
    uint8_t ip_version,protocol;
    uint8_t src[16],dst[16];
    uint16_t sport,dport;
    uint8_t have_ports,tcp_flags,fragment;
    uint32_t wire_bytes,captured_bytes,prefix_bytes;
    uint8_t shard,header_only;
    uint32_t actual_read_bytes;
} PacketRecord;
#include "ndr_scope_monitor.h"
typedef struct {
    atomic_uint state;
    atomic_uint track_claim[TRACKS]; /* 0 ready, 1 sorter-owned, 2 analyzed */
    PacketRecord r;
} Slot;
typedef struct {
    atomic_uint state;
    unsigned n;
    uint32_t index[MAX_BATCH];
} Batch;
typedef struct {
    atomic_uint_fast64_t packets,bytes,syn,synack,rst,udp,icmp,other;
    atomic_uint_fast64_t fast_alarm_candidates;
} Immediate;
typedef struct {
    uint64_t packets,wire_bytes,syn,synack,rst,udp,icmp,other;
    uint64_t regressions,late_records,batches;
    uint64_t last_monotonic_ns,first_monotonic_ns;
    uint64_t first_sequence,last_sequence;
    uint64_t checksum; /* deterministic order checksum for this shard */
} Analysis;
typedef struct Engine Engine;
struct Engine {
    Slot *slots;
    Monitor monitor;
    /* Bitmap per shard: preallocated metadata slab directory, no work queue. */
    atomic_uint_fast64_t *occupied[MAX_SHARDS];
    uint32_t bitmap_words;
    atomic_uint_fast64_t bitmap_scans;
    uint32_t cap, mask;
    unsigned n_shards;
    Batch batches[TRACKS][MAX_SHARDS];
    atomic_uint_fast64_t next_seq,scan_hint;
    atomic_uint_fast64_t accepted,dropped,invalid,pcap_truncated,prefix_skipped_bytes;
    atomic_uint_fast64_t active_capture,finished_capture,session_skips;
    atomic_uint_fast64_t clock_failures;
    atomic_uint_fast64_t live_loss_kernel;
    atomic_uint_fast64_t max_backpressure_us;
    atomic_uint_fast64_t first_sort_ns[TRACKS],first_analyze_ns[TRACKS],last_ingest_ns;
    char run_nonce[33];
    atomic_bool capture_done;
    atomic_uint_fast64_t max_seen_mono;
    atomic_uint_fast64_t max_seen_event;
    bool sort_by_capture;
    atomic_uint_fast64_t last_fast_second;
    Immediate immediate;
    Analysis results[TRACKS][MAX_SHARDS];
    uint64_t reorder_ns[TRACKS],run_id;
    uint32_t fast_threshold,pace_us;
    const char *capture_paths[MAX_CAPTURES];
    unsigned n_inputs;
    const char *iface;
    int live_seconds;
    int capture_workers;
    PacketRecord id_samples[ID_SAMPLE];
    atomic_uint samples_saved;
};
typedef struct {Engine *e;int track,shard;} Worker;
typedef struct {Engine *e;int index;} CaptureArg;
static uint64_t nsclock(clockid_t clockid){struct timespec t;if(clock_gettime(clockid,&t))return 0;return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static void idle(void){struct timespec t={.tv_sec=0,.tv_nsec=200000L};nanosleep(&t,NULL);}
static uint16_t be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|(uint16_t)p[1]);}
static uint32_t rd32(const uint8_t *p,bool le){return le? (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24) : (uint32_t)p[3]|((uint32_t)p[2]<<8)|((uint32_t)p[1]<<16)|((uint32_t)p[0]<<24);}
static void max_atomic(atomic_uint_fast64_t *a,uint64_t v){uint64_t old=atomic_load(a);while(v>old&&!atomic_compare_exchange_weak(a,&old,v)){} }
static uint64_t hash_bytes(uint64_t h,const uint8_t *v,size_t n){for(size_t i=0;i<n;++i){h^=v[i];h*=UINT64_C(1099511628211);}return h;}
static uint64_t endpoint_hash(const PacketRecord *p){
    uint64_t h=UINT64_C(14695981039346656037);
    uint8_t v[6]={p->ip_version,p->protocol,(uint8_t)(p->sport>>8),(uint8_t)p->sport,(uint8_t)(p->dport>>8),(uint8_t)p->dport};
    h=hash_bytes(h,v,6);h=hash_bytes(h,p->src,16);return hash_bytes(h,p->dst,16);
}
static bool decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p){
    size_t off=0;uint16_t eth=0;
    if(dlt==1){
        if(n<14)return false;
        eth=be16(f+12);off=14;
        for(int i=0;i<4&&(eth==0x8100||eth==0x88a8||eth==0x9100);i++){
            if(n<off+4)return false;
            eth=be16(f+off+2);off+=4;
        }
        if(eth!=0x0800&&eth!=0x86dd)return false;
    }else if(dlt==113){if(n<16)return false;eth=be16(f+14);off=16;}
    else if(dlt==276){if(n<20)return false;eth=be16(f);off=20;}
    else if(dlt!=101)return false;
    if(n<=off)return false;
    const uint8_t *ip=f+off;size_t len=n-off,pos=0;uint8_t proto;
    if((ip[0]>>4)==4){
        if(len<20)return false;
        size_t ihl=(ip[0]&15u)*4u;if(ihl<20||ihl>len)return false;
        uint16_t total=be16(ip+2);
        if(total<ihl)return false;
        if(len>total)len=total;
        p->ip_version=4;proto=ip[9];memcpy(p->src,ip+12,4);memcpy(p->dst,ip+16,4);
        uint16_t frag=be16(ip+6);p->fragment=(frag&0x3fffu)!=0; if(frag&0x1fffu){p->protocol=proto;return true;}pos=ihl;
    }else if((ip[0]>>4)==6){
        if(len<40)return false;
        uint32_t total=40u+be16(ip+4);
        if(len>total)len=total;
        p->ip_version=6;proto=ip[6];pos=40;
        memcpy(p->src,ip+8,16);memcpy(p->dst,ip+24,16);
        for(int i=0;i<8;i++){
            if(proto!=0&&proto!=43&&proto!=60&&proto!=44&&proto!=51)break;
            if(pos+2>len)return false;
            uint8_t nxt=ip[pos];size_t elen;
            if(proto==44){elen=8;if(pos+8>len)return false;uint16_t frag=be16(ip+pos+2);p->fragment=true;if(frag&0xfff8u){p->protocol=nxt;return true;}}
            else if(proto==51)elen=((size_t)ip[pos+1]+2u)*4u;
            else elen=((size_t)ip[pos+1]+1u)*8u;
            if(elen<8||elen>len-pos)return false;
            pos+=elen;proto=nxt;
        }
    }else return false;
    p->protocol=proto;
    if(proto==6&&pos+20<=len){
        uint8_t hdr=(uint8_t)((ip[pos+12]>>4)*4u);if(hdr>=20&&pos+hdr<=len){p->tcp_flags=ip[pos+13];p->have_ports=1;}
    }else if(proto==17&&pos+8<=len)p->have_ports=1;
    if(p->have_ports){p->sport=be16(ip+pos);p->dport=be16(ip+pos+2);}
    return true;
}
static int reserve_slot(Engine *e){
    unsigned shift=0;for(unsigned tries=0;tries<e->cap;tries++){
        uint64_t cursor=atomic_fetch_add_explicit(&e->scan_hint,1,memory_order_relaxed);
        unsigned i=(unsigned)(cursor&e->mask),zero=CAP_FREE;
        if(atomic_compare_exchange_strong_explicit(&e->slots[i].state,&zero,CAP_WRITING,memory_order_acq_rel,memory_order_relaxed))return (int)i;
        if(++shift==256){shift=0;sched_yield();}
    }
    return -1;
}
static void immediate_account(Engine *e,const PacketRecord *p){
    atomic_fetch_add(&e->immediate.packets,1);atomic_fetch_add(&e->immediate.bytes,p->wire_bytes);
    if(p->protocol==6){if((p->tcp_flags&18u)==2u)atomic_fetch_add(&e->immediate.syn,1);if((p->tcp_flags&18u)==18u)atomic_fetch_add(&e->immediate.synack,1);if(p->tcp_flags&4u)atomic_fetch_add(&e->immediate.rst,1);}
    else if(p->protocol==17)atomic_fetch_add(&e->immediate.udp,1);
    else if(p->protocol==1||p->protocol==58)atomic_fetch_add(&e->immediate.icmp,1);
    else atomic_fetch_add(&e->immediate.other,1);
    /* The immediate counters are intentionally NOT attack verdicts. */
}
static void ingest(Engine *e,const uint8_t *bytes,size_t n,uint32_t caplen,uint32_t wire,unsigned dlt,uint64_t orig_ns,int capture_id,
                   uint64_t utc,uint64_t mono,bool header_only,uint32_t actual_read_bytes){
    /* Stamping occurs in capture worker before optional full-frame reads. */
    if(!utc||!mono){atomic_fetch_add(&e->clock_failures,1);return;}
    int ix=reserve_slot(e);
    if(ix<0){atomic_fetch_add(&e->dropped,1);return;}
    Slot *s=&e->slots[ix];PacketRecord *p=&s->r;memset(p,0,sizeof *p);
    p->receive_realtime_ns=utc;p->receive_monotonic_ns=mono;p->original_capture_ns=orig_ns;
    p->event_order_ns=e->sort_by_capture?orig_ns:mono;
    p->sequence=atomic_fetch_add_explicit(&e->next_seq,1,memory_order_relaxed)+1;
    p->source_capture=(uint16_t)capture_id;p->wire_bytes=wire;p->captured_bytes=caplen;p->prefix_bytes=(uint32_t)n;
    p->header_only=(uint8_t)header_only;p->actual_read_bytes=actual_read_bytes;
    if(!decode(bytes,n,dlt,p))atomic_fetch_add(&e->invalid,1);
    if(wire>caplen)atomic_fetch_add(&e->pcap_truncated,1);
    if(caplen>n)atomic_fetch_add(&e->prefix_skipped_bytes,caplen-n);
    p->shard=(uint8_t)(endpoint_hash(p)%e->n_shards);
    atomic_store_explicit(&s->track_claim[0],0,memory_order_relaxed);
    atomic_store_explicit(&s->track_claim[1],0,memory_order_relaxed);
    unsigned sample=atomic_fetch_add(&e->samples_saved,1);
    if(sample<ID_SAMPLE)e->id_samples[sample]=*p;
    immediate_account(e,p);
    monitor_account(&e->monitor,p,header_only,monitor_event_ns(&e->monitor,orig_ns,mono),mono,actual_read_bytes);
    atomic_fetch_add(&e->accepted,1);
    max_atomic(&e->max_seen_mono,mono);
    max_atomic(&e->last_ingest_ns,nsclock(CLOCK_MONOTONIC));
    atomic_store_explicit(&s->state,CAP_LIVE,memory_order_release);
    atomic_fetch_or_explicit(&e->occupied[p->shard][(unsigned)ix>>6],UINT64_C(1)<<((unsigned)ix&63u),memory_order_release);
    max_atomic(&e->max_seen_event,p->event_order_ns);
}
static int cmp_slots(const void *av,const void *bv,void *opaque){
    const Engine *e=opaque;uint32_t a=*(const uint32_t*)av,b=*(const uint32_t*)bv;
    const PacketRecord *p=&e->slots[a].r,*q=&e->slots[b].r;
    if(p->event_order_ns<q->event_order_ns)return -1;
    if(p->event_order_ns>q->event_order_ns)return 1;
    if(p->sequence<q->sequence)return -1;
    return p->sequence>q->sequence?1:0;
}
static void *sort_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];
    uint32_t *eligible=calloc(MAX_BATCH,sizeof *eligible);
    if(!eligible){fprintf(stderr,"sort scratch allocation failed\n");abort();}
    for(;;){
        if(atomic_load_explicit(&b->state,memory_order_acquire)!=BATCH_FREE){idle();continue;}
        bool done=atomic_load_explicit(&e->capture_done,memory_order_acquire);
        uint64_t now=e->sort_by_capture?atomic_load(&e->max_seen_event):nsclock(CLOCK_MONOTONIC);
        uint64_t end=(now>e->reorder_ns[w->track]?now-e->reorder_ns[w->track]:0);
        uint32_t count=0;
        for(uint32_t word=0;word<e->bitmap_words && count<MAX_BATCH;word++){
            uint64_t bits=atomic_load_explicit(&e->occupied[w->shard][word],memory_order_acquire);
            atomic_fetch_add_explicit(&e->bitmap_scans,1,memory_order_relaxed);
            while(bits && count<MAX_BATCH){
                unsigned bit=(unsigned)__builtin_ctzll(bits);
                bits&=bits-1u;
                uint32_t i=(word<<6)+bit;
                if(i>=e->cap)continue;
                Slot *s=&e->slots[i];
                if(atomic_load_explicit(&s->track_claim[w->track],memory_order_acquire)!=0)continue;
                if(atomic_load_explicit(&s->state,memory_order_acquire)!=CAP_LIVE)continue;
                if(s->r.shard!=w->shard)continue;
                if(!done && s->r.event_order_ns>end)continue;
                /* Claim ownership before sorting, preventing recycle/ABA. */
                unsigned expected=0;
                if(atomic_compare_exchange_strong_explicit(&s->track_claim[w->track],&expected,1,memory_order_acq_rel,memory_order_relaxed))eligible[count++]=i;
            }
        }
        if(!count){
            if(done){
                /* Other worker may still be reading? capture_done is published after all producers join. */
                break;
            }
            idle();continue;
        }
        qsort_r(eligible,count,sizeof eligible[0],cmp_slots,e);
        unsigned expected=BATCH_FREE;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&expected,BATCH_WRITING,memory_order_acq_rel,memory_order_relaxed))continue;
        b->n=0;
        for(unsigned i=0;i<count;i++)b->index[b->n++]=eligible[i];
        if(b->n){
            uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
            atomic_compare_exchange_strong(&e->first_sort_ns[w->track],&zero,stamp);
        }
        atomic_store_explicit(&b->state,BATCH_READY,memory_order_release);
    }
    free(eligible);return NULL;
}
static void account(Analysis *a,const PacketRecord *p){
    a->packets++;a->wire_bytes+=p->wire_bytes;
    if(p->protocol==6){if((p->tcp_flags&18u)==2u)a->syn++;if((p->tcp_flags&18u)==18u)a->synack++;if(p->tcp_flags&4u)a->rst++;}
    else if(p->protocol==17)a->udp++;
    else if(p->protocol==1||p->protocol==58)a->icmp++;
    else a->other++;
    if(!a->first_monotonic_ns)a->first_monotonic_ns=p->event_order_ns;
    if(p->event_order_ns<a->last_monotonic_ns)a->regressions++;
    if(a->last_monotonic_ns && p->event_order_ns<a->last_monotonic_ns)a->late_records++;
    if(!a->first_sequence)a->first_sequence=p->sequence;
    a->last_monotonic_ns=p->event_order_ns;a->last_sequence=p->sequence;
    a->checksum^=p->sequence*UINT64_C(11400714819323198485);
}
static void *analyze_worker(void *arg){
    Worker *w=arg;Engine *e=w->e;Batch *b=&e->batches[w->track][w->shard];Analysis *a=&e->results[w->track][w->shard];
    for(;;){
        unsigned wanted=BATCH_READY;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&wanted,BATCH_ANALYZING,memory_order_acq_rel,memory_order_relaxed)){
            if(atomic_load_explicit(&e->capture_done,memory_order_acquire)){
                bool pending=false;
                for(uint32_t word=0;word<e->bitmap_words && !pending;word++){
                    uint64_t bits=atomic_load_explicit(&e->occupied[w->shard][word],memory_order_acquire);
                    while(bits){
                        unsigned bit=(unsigned)__builtin_ctzll(bits);bits&=bits-1u;
                        uint32_t i=(word<<6)+bit;
                        if(i>=e->cap)continue;
                        Slot *s=&e->slots[i];
                        if(atomic_load_explicit(&s->state,memory_order_acquire)==CAP_LIVE &&
                            s->r.shard==w->shard && atomic_load_explicit(&s->track_claim[w->track],memory_order_acquire)!=2){
                            pending=true;break;
                        }
                    }
                }
                if(!pending && atomic_load_explicit(&b->state,memory_order_acquire)==BATCH_FREE)break;
            }
            idle();continue;
        }
        uint64_t stamp=nsclock(CLOCK_MONOTONIC),zero=0;
        atomic_compare_exchange_strong(&e->first_analyze_ns[w->track],&zero,stamp);
        for(unsigned j=0;j<b->n;j++){
            Slot *s=&e->slots[b->index[j]];
            account(a,&s->r);
            atomic_store_explicit(&s->track_claim[w->track],2,memory_order_release);
            if(atomic_load_explicit(&s->track_claim[1-w->track],memory_order_acquire)==2){
                /* Clear bitmap BEFORE freeing slot; allocator cannot reuse until CAP_FREE. */
                unsigned ix=b->index[j];
                atomic_fetch_and_explicit(&e->occupied[s->r.shard][ix>>6],~(UINT64_C(1)<<(ix&63u)),memory_order_acq_rel);
                atomic_store_explicit(&s->state,CAP_FREE,memory_order_release);
            }
        }
        a->batches++;
        b->n=0;atomic_store_explicit(&b->state,BATCH_FREE,memory_order_release);
    }
    return NULL;
}
static int capture_pcap(Engine *e,const char *path,int worker){
    FILE *f=fopen(path,"rb");if(!f){perror(path);return -1;}
    uint8_t hdr[24];if(fread(hdr,1,24,f)!=24){fclose(f);return -1;}
    bool le,ns=false;
    if(hdr[0]==0xd4&&hdr[1]==0xc3&&hdr[2]==0xb2&&hdr[3]==0xa1)le=true;
    else if(hdr[0]==0xa1&&hdr[1]==0xb2&&hdr[2]==0xc3&&hdr[3]==0xd4)le=false;
    else if(hdr[0]==0x4d&&hdr[1]==0x3c&&hdr[2]==0xb2&&hdr[3]==0xa1){le=true;ns=true;}
    else if(hdr[0]==0xa1&&hdr[1]==0xb2&&hdr[2]==0x3c&&hdr[3]==0x4d){le=false;ns=true;}
    else {fprintf(stderr,"unsupported PCAP magic: %s\n",path);fclose(f);return -1;}
    unsigned dlt=rd32(hdr+20,le);
    struct stat st;
    if(fstat(fileno(f),&st)){fclose(f);return -1;}
    uint64_t file_bytes=(uint64_t)st.st_size;
    uint8_t prefix[PREFIX];
    while(1){
        uint8_t ph[16];size_t rd=fread(ph,1,16,f);
        if(!rd)break;
        if(rd!=16){fprintf(stderr,"truncated PCAP record header %s\n",path);fclose(f);return -1;}
        uint32_t sec=rd32(ph,le),frac=rd32(ph+4,le),caplen=rd32(ph+8,le),wire=rd32(ph+12,le);
        if(caplen>MAX_FRAME||!wire||caplen>wire){fprintf(stderr,"invalid PCAP caplen %s\n",path);fclose(f);return -1;}
        uint32_t take=caplen>PREFIX?PREFIX:caplen;
        if(fread(prefix,1,take,f)!=take){fprintf(stderr,"truncated PCAP packet %s\n",path);fclose(f);return -1;}
        uint32_t remain=caplen-take;
        off_t cursor=ftello(f);
        if(cursor<0 || (uint64_t)cursor>file_bytes || (uint64_t)remain>file_bytes-(uint64_t)cursor){
            fprintf(stderr,"truncated PCAP record data %s\n",path);fclose(f);return -1;
        }
        if(frac>=(ns?1000000000u:1000000u)){fprintf(stderr,"invalid PCAP subsecond %s\n",path);fclose(f);return -1;}
        uint64_t capture_ns=(uint64_t)sec*UINT64_C(1000000000)+(uint64_t)frac*(ns?1u:1000u);
        uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
        PacketRecord peek={0};(void)decode(prefix,take,dlt,&peek);
        bool header_only=monitor_before_read(&e->monitor,&peek,monitor_event_ns(&e->monitor,capture_ns,mono));
        uint32_t fetched=take;
        if(header_only){
            /* Offline seek avoids reading captured payload in incident monitor mode. */
            if(remain && fseeko(f,(off_t)remain,SEEK_CUR)){
                fprintf(stderr,"seek failed %s\n",path);fclose(f);return -1;
            }
        }else{
            /* Normal-mode byte acquisition; downstream V11.6 metadata worker
             * still does NOT implement a real L7 application parser. */
            uint8_t discard[8192];
            while(remain){
                uint32_t count=remain>sizeof discard?(uint32_t)sizeof discard:remain;
                if(fread(discard,1,count,f)!=count){fprintf(stderr,"normal read failed %s\n",path);fclose(f);return -1;}
                remain-=count;fetched+=count;
            }
        }
        ingest(e,prefix,take,caplen,wire,dlt,capture_ns,worker,utc,mono,header_only,fetched);
        if(e->pace_us){struct timespec t={.tv_sec=e->pace_us/1000000u,.tv_nsec=(long)(e->pace_us%1000000u)*1000L};nanosleep(&t,NULL);}
    }
    fclose(f);return 0;
}
#ifdef __linux__
static int capture_live(Engine *e,int worker){
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK,htons(ETH_P_ALL));
    if(fd<0){perror("AF_PACKET (CAP_NET_RAW needed)");return -1;}
    unsigned ifindex=if_nametoindex(e->iface);if(!ifindex){perror("interface");close(fd);return -1;}
    struct sockaddr_ll sa={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),.sll_ifindex=(int)ifindex};
    if(bind(fd,(void*)&sa,sizeof sa)<0){perror("bind AF_PACKET");close(fd);return -1;}
    if(e->capture_workers>1){
        unsigned fanout=(unsigned)(getpid()&0xffffu)|((unsigned)PACKET_FANOUT_HASH<<16);
        if(setsockopt(fd,SOL_PACKET,PACKET_FANOUT,&fanout,sizeof fanout)<0){perror("PACKET_FANOUT");close(fd);return -1;}
    }
    uint64_t begin=nsclock(CLOCK_MONOTONIC);uint8_t prefix[PREFIX];
    while(nsclock(CLOCK_MONOTONIC)-begin<(uint64_t)e->live_seconds*UINT64_C(1000000000)){
        ssize_t wire=recv(fd,prefix,sizeof prefix,MSG_TRUNC);
        if(wire<0){if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR){idle();continue;}perror("packet recv");close(fd);return -1;}
        uint64_t utc=nsclock(CLOCK_REALTIME),mono=nsclock(CLOCK_MONOTONIC);
        PacketRecord peek={0};(void)decode(prefix,(size_t)wire<PREFIX?(size_t)wire:PREFIX,1,&peek);
        bool header_only=monitor_before_read(&e->monitor,&peek,mono);
        uint32_t take=(uint32_t)((size_t)wire<PREFIX?(size_t)wire:PREFIX);
        ingest(e,prefix,take,(uint32_t)wire,(uint32_t)wire,1,0,worker,utc,mono,header_only,take);
    }
    struct tpacket_stats stats; socklen_t slen=sizeof stats;
    if(!getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&slen))atomic_fetch_add(&e->live_loss_kernel,stats.tp_drops);
    close(fd);return 0;
}
#endif
static void *capture_worker(void *arg){
    CaptureArg *c=arg;Engine *e=c->e;int rc;
    if(e->iface){
#ifdef __linux__
        rc=capture_live(e,c->index);
#else
        rc=-1;
#endif
    }else rc=capture_pcap(e,e->capture_paths[c->index],c->index);
    if(rc)atomic_fetch_add(&e->session_skips,1);
    atomic_fetch_add(&e->finished_capture,1);
    return NULL;
}
static bool uint_arg(const char *s,uint32_t *out){char *end=NULL;errno=0;unsigned long v=strtoul(s,&end,10);if(errno||!end||*end||v>UINT32_MAX)return false;*out=(uint32_t)v;return true;}
static void show_id(const PacketRecord *p){
    char src[INET6_ADDRSTRLEN],dst[INET6_ADDRSTRLEN];
    int af=p->ip_version==6?AF_INET6:AF_INET;
    inet_ntop(af,p->src,src,sizeof src);inet_ntop(af,p->dst,dst,sizeof dst);
    printf("{\"utc_ns\":%" PRIu64 ",\"monotonic_ns\":%" PRIu64 ",\"original_capture_ns\":%" PRIu64 ",\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,\"protocol\":%u,\"ports_valid\":%s,\"sequence\":%" PRIu64 "}",
        p->receive_realtime_ns,p->receive_monotonic_ns,p->original_capture_ns,src,p->sport,dst,p->dport,p->protocol,p->have_ports?"true":"false",p->sequence);
}
int main(int argc,char **argv){
    Engine *e=calloc(1,sizeof *e);if(!e)return 2;
    e->cap=16384u;e->n_shards=2;e->reorder_ns[0]=UINT64_C(10000000000);e->reorder_ns[1]=UINT64_C(15000000000);
    e->capture_workers=2;e->live_seconds=5;
    e->monitor.recover_s=5;
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--pcap")&&i+1<argc){if(e->n_inputs==MAX_CAPTURES){fprintf(stderr,"too many PCAPs\n");return 2;}e->capture_paths[e->n_inputs++]=argv[++i];}
        else if(!strcmp(argv[i],"--iface")&&i+1<argc)e->iface=argv[++i];
        else if(!strcmp(argv[i],"--slots")&&i+1<argc){if(!uint_arg(argv[++i],&e->cap)){return 2;}}
        else if(!strcmp(argv[i],"--shards")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v)){return 2;}e->n_shards=v;}
        else if(!strcmp(argv[i],"--reorder-ms")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->reorder_ns[0]=(uint64_t)v*1000000u;e->reorder_ns[1]=(uint64_t)(v+5)*1000000u;}
        else if(!strcmp(argv[i],"--sort-clock")&&i+1<argc){
            const char *mode=argv[++i];
            if(!strcmp(mode,"capture"))e->sort_by_capture=true;
            else if(!strcmp(mode,"receive"))e->sort_by_capture=false;
            else return 2;
        }
        else if(!strcmp(argv[i],"--test-alarm-pps")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.threshold_pps))return 2;}
        else if(!strcmp(argv[i],"--recover-s")&&i+1<argc){if(!uint_arg(argv[++i],&e->monitor.recover_s))return 2;}
        else if(!strcmp(argv[i],"--rate-clock")&&i+1<argc){
            const char *clock=argv[++i];
            if(!strcmp(clock,"capture"))e->monitor.rate_clock_capture=true;
            else if(!strcmp(clock,"receive"))e->monitor.rate_clock_capture=false;
            else return 2;
        }
        else if(!strcmp(argv[i],"--pace-us")&&i+1<argc){if(!uint_arg(argv[++i],&e->pace_us))return 2;}
        else if(!strcmp(argv[i],"--seconds")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->live_seconds=(int)v;}
        else if(!strcmp(argv[i],"--capture-workers")&&i+1<argc){uint32_t v;if(!uint_arg(argv[++i],&v))return 2;e->capture_workers=(int)v;}
        else {fprintf(stderr,"unknown argument: %s\n",argv[i]);return 2;}
    }
    if((e->iface && e->monitor.rate_clock_capture)||(e->iface && e->sort_by_capture)||(e->iface && e->n_inputs)||(!e->iface&&!e->n_inputs)||e->n_shards==0||e->n_shards>MAX_SHARDS||e->cap<1024||e->cap>(1u<<22)||(e->cap&(e->cap-1u))||e->capture_workers<1||e->capture_workers>8||e->live_seconds<1){fprintf(stderr,"invalid config\n");return 2;}
    /* A per-run nonce and ingestion sequence make packet IDs unambiguous in a run. */
    unsigned char nonce[16];FILE *rng=fopen("/dev/urandom","rb");
    if(!rng || fread(nonce,1,16,rng)!=16){fprintf(stderr,"run nonce unavailable\n");return 2;}
    fclose(rng);
    for(int i=0;i<16;i++)sprintf(e->run_nonce+i*2,"%02x",nonce[i]);
    e->run_nonce[32]=0;
    if(!atomic_is_lock_free(&e->next_seq)||!atomic_is_lock_free(&e->immediate.packets)){fprintf(stderr,"atomic counters not lock-free on this CPU\n");return 2;}
    e->mask=e->cap-1;e->bitmap_words=e->cap/64u;
    for(unsigned i=0;i<e->n_shards;i++){
        e->occupied[i]=calloc(e->bitmap_words,sizeof *e->occupied[i]);
        if(!e->occupied[i]){perror("slab directory allocation");return 2;}
    }
    e->slots=calloc(e->cap,sizeof *e->slots);
    e->monitor.entries=calloc(NDR_MONITOR_CAP,sizeof *e->monitor.entries);
    e->monitor.episodes=calloc(NDR_MAX_EPISODES,sizeof *e->monitor.episodes);
    if(!e->slots || !e->monitor.entries || !e->monitor.episodes){perror("slot/monitor allocation");return 2;}
    if(!atomic_is_lock_free(&e->monitor.entries[0].current_epoch_rate)){
        fprintf(stderr,"scope rate atomics not lock-free\n");return 2;
    }
    if(!atomic_is_lock_free(&e->slots[0].state)){fprintf(stderr,"slot states not lock-free on this CPU\n");return 2;}
    const int ncap=e->iface?e->capture_workers:(int)e->n_inputs;
    pthread_t capthread[MAX_CAPTURES],sortthread[TRACKS][MAX_SHARDS],analysisthread[TRACKS][MAX_SHARDS];
    Worker w[TRACKS][MAX_SHARDS];CaptureArg ca[MAX_CAPTURES];
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++){
        w[t][s]=(Worker){.e=e,.track=t,.shard=(int)s};
        if(pthread_create(&analysisthread[t][s],NULL,analyze_worker,&w[t][s]))abort();
        if(pthread_create(&sortthread[t][s],NULL,sort_worker,&w[t][s]))abort();
    }
    for(int i=0;i<ncap;i++){
        ca[i]=(CaptureArg){.e=e,.index=i};
        if(pthread_create(&capthread[i],NULL,capture_worker,&ca[i]))abort();
    }
    for(int i=0;i<ncap;i++)pthread_join(capthread[i],NULL);
    atomic_store_explicit(&e->capture_done,true,memory_order_release);
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++)pthread_join(sortthread[t][s],NULL);
    for(unsigned t=0;t<TRACKS;t++)for(unsigned s=0;s<e->n_shards;s++)pthread_join(analysisthread[t][s],NULL);
    uint64_t pkt[TRACKS]={0},wire[TRACKS]={0},syn[TRACKS]={0},bad[TRACKS]={0},sumcheck[TRACKS]={0};
    printf("{\"status\":\"%s\",\"pipeline\":\"lock_free_fixed_slot_pool\",\"capture_workers\":%d,\"sort_workers\":%u,\"analyze_workers\":%u,\"slots\":%u,",
        atomic_load(&e->session_skips)?"CAPTURE_ERROR":"COMPLETE",ncap,2*e->n_shards,2*e->n_shards,e->cap);
    printf("\"pool_index\":\"sharded_atomic_occupancy_bitmap\",\"pool_bitmap_words_scanned\":%" PRIu64 ",",atomic_load(&e->bitmap_scans));
    printf("\"run_nonce\":\"%s\",\"ordering_clock\":\"%s\",",e->run_nonce,e->sort_by_capture?"original_pcap_timestamp":"local_receive_monotonic");
    printf("\"local_receive_timestamps\":true,\"packet_id_fields\":[\"run_nonce\",\"receive_utc_ns\",\"src_ip\",\"src_port\",\"dst_ip\",\"dst_port\",\"protocol\",\"capture_source\",\"ingress_sequence\"],");
    printf("\"recorded\":%" PRIu64 ",\"pool_drops\":%" PRIu64 ",\"capture_errors\":%" PRIu64 ",\"invalid_network_headers\":%" PRIu64 ",\"source_snaplen_truncated_records\":%" PRIu64 ",\"prefix_skipped_bytes\":%" PRIu64 ",\"kernel_drops\":%" PRIu64 ",",
        atomic_load(&e->accepted),atomic_load(&e->dropped),atomic_load(&e->session_skips),atomic_load(&e->invalid),atomic_load(&e->pcap_truncated),atomic_load(&e->prefix_skipped_bytes),atomic_load(&e->live_loss_kernel));
    printf("\"immediate\":{\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"tcp_syn\":%" PRIu64 "},",
        atomic_load(&e->immediate.packets),atomic_load(&e->immediate.bytes),atomic_load(&e->immediate.syn));
    printf("\"tracks\":[");
    for(unsigned t=0;t<TRACKS;t++){
        if(t)printf(",");
        printf("{\"reorder_ms\":%" PRIu64 ",\"shards\":[",e->reorder_ns[t]/UINT64_C(1000000));
        for(unsigned s=0;s<e->n_shards;s++){
            Analysis *a=&e->results[t][s];if(s)printf(",");
            printf("{\"id\":%u,\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"syn\":%" PRIu64 ",\"out_of_order\":%" PRIu64 ",\"batches\":%" PRIu64 "}",s,a->packets,a->wire_bytes,a->syn,a->regressions,a->batches);
            pkt[t]+=a->packets;wire[t]+=a->wire_bytes;syn[t]+=a->syn;bad[t]+=a->regressions;sumcheck[t]^=a->checksum;
        }
        printf("],\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"syn\":%" PRIu64 ",\"out_of_order\":%" PRIu64 ",\"checksum\":%" PRIu64 "}",pkt[t],wire[t],syn[t],bad[t],sumcheck[t]);
    }
    printf("],\"overlap\":{\"last_ingest_monotonic_ns\":%" PRIu64 ",\"tracks\":[",atomic_load(&e->last_ingest_ns));
    for(unsigned t=0;t<TRACKS;t++){
        if(t)printf(",");
        uint64_t last=atomic_load(&e->last_ingest_ns);
        uint64_t first_sort=atomic_load(&e->first_sort_ns[t]);
        uint64_t first_analyze=atomic_load(&e->first_analyze_ns[t]);
        printf("{\"sort_started_before_last_ingest\":%s,\"analyze_started_before_last_ingest\":%s}",
            first_sort&&first_sort<last?"true":"false",first_analyze&&first_analyze<last?"true":"false");
    }
    printf("]},\"id_samples\":[");
    unsigned sn=atomic_load(&e->samples_saved);if(sn>ID_SAMPLE)sn=ID_SAMPLE;
    for(unsigned i=0;i<sn;i++){if(i)printf(",");show_id(&e->id_samples[i]);}
    uint64_t active=0,scopes=0,byvector[5]={0},episode_count=0;
    for(uint32_t i=0;i<NDR_MONITOR_CAP;i++){
        MonitorScope *scope=&e->monitor.entries[i];
        if(atomic_load_explicit(&scope->initialized,memory_order_acquire)!=NDR_MONITOR_READY)continue;
        scopes++;if(scope->key.vector<5)byvector[scope->key.vector]++;
        if(atomic_load_explicit(&scope->mode,memory_order_acquire)==NDR_MONITOR_HEADERS)active++;
        episode_count+=atomic_load_explicit(&scope->episodes,memory_order_relaxed);
    }
    printf("],\"attack_monitor\":{\"gate\":\"EXPERIMENTAL_RATE_ONLY\",\"test_threshold_pps\":%u,\"rate_clock\":\"%s\","
           "\"scope_capacity\":%u,\"allocated_scopes\":%" PRIu64 ",\"scope_overflows\":%" PRIu64 ","
           "\"scope_registration_races\":%" PRIu64 ",\"rate_late_records\":%" PRIu64 ","
           "\"alarm_openings\":%" PRIu64 ",\"episode_count\":%" PRIu64 ","
           "\"first_alarm_receive_monotonic_ns\":%" PRIu64 ",\"alarm_before_last_ingest\":%s,"
           "\"recoveries\":%" PRIu64 ",\"active_scopes_at_end\":%" PRIu64 ","
           "\"header_only_packets\":%" PRIu64 ",\"normal_packets\":%" PRIu64 ","
           "\"source_bytes_fetched\":%" PRIu64 ",\"source_bytes_skipped\":%" PRIu64 ","
           "\"scope_counts\":{\"g01\":%" PRIu64 ",\"g02\":%" PRIu64 ",\"g04\":%" PRIu64 "},"
           "\"episode_record_capacity\":%u,\"episode_record_overflows\":%" PRIu64 ",\"episodes_sample\":[",

           e->monitor.threshold_pps,e->monitor.rate_clock_capture?"original_pcap_timestamp":"local_receive_monotonic",
           NDR_MONITOR_CAP,scopes,atomic_load(&e->monitor.overflows),atomic_load(&e->monitor.registration_races),
           atomic_load(&e->monitor.late_rate_records),atomic_load(&e->monitor.transitions_open),episode_count,
           atomic_load(&e->monitor.first_alarm_receive_monotonic_ns),
           atomic_load(&e->monitor.first_alarm_receive_monotonic_ns)!=0 &&
               atomic_load(&e->monitor.first_alarm_receive_monotonic_ns)<atomic_load(&e->last_ingest_ns)?"true":"false",
           atomic_load(&e->monitor.transitions_close),active,atomic_load(&e->monitor.total_header_packets),
           atomic_load(&e->monitor.total_full_packets),atomic_load(&e->monitor.total_bytes_fetched),
           atomic_load(&e->monitor.total_bytes_skipped),byvector[1],byvector[2],byvector[4],
           NDR_MAX_EPISODES,atomic_load(&e->monitor.episode_overflows));
    uint64_t nepisodes=atomic_load(&e->monitor.episode_cursor);
    if(nepisodes>NDR_MAX_EPISODES)nepisodes=NDR_MAX_EPISODES;
    if(nepisodes>64)nepisodes=64;
    for(uint64_t j=0;j<nepisodes;j++){
        MonitorEpisode *ep=&e->monitor.episodes[j];
        unsigned state=atomic_load_explicit(&ep->state,memory_order_acquire);
        if(j)printf(",");
        MonitorScope *scope=&e->monitor.entries[ep->scope_id];
        uint64_t end=state==2?ep->ended_ns:atomic_load(&scope->last_observed_ns);
        uint64_t h=state==2?ep->end_headers:atomic_load(&scope->header_packets);
        uint64_t w=state==2?ep->end_header_wire:atomic_load(&scope->header_wire_bytes);
        uint64_t skipped=state==2?ep->end_skipped:atomic_load(&scope->header_skipped_bytes);
        printf("{\"scope_id\":%u,\"vector\":%u,\"port\":%u,\"start_ns\":%" PRIu64 ","
               "\"last_observed_ns\":%" PRIu64 ",\"observed_duration_ns\":%" PRIu64 ","
               "\"end_type\":\"%s\",\"header_packets\":%" PRIu64 ",\"header_wire_bytes\":%" PRIu64 ","
               "\"source_bytes_skipped\":%" PRIu64 "}",
               ep->scope_id,ep->vector,ep->port,ep->started_ns,end,
               end>=ep->started_ns?end-ep->started_ns:0,
               state==2?"QUIET_HOLDDOWN":"OPEN_AT_EOF",
               h>=ep->base_headers?h-ep->base_headers:0,
               w>=ep->base_header_wire?w-ep->base_header_wire:0,
               skipped>=ep->base_skipped?skipped-ep->base_skipped:0);
    }
    printf("]},\"equal_track_count\":%s}\n",pkt[0]==pkt[1]?"true":"false");
    int rc=atomic_load(&e->session_skips)?1:0;
    if(pkt[0]!=pkt[1]||pkt[0]!=atomic_load(&e->accepted)||atomic_load(&e->dropped))rc=1;
    for(unsigned i=0;i<e->n_shards;i++)free(e->occupied[i]);
    free(e->monitor.episodes);free(e->monitor.entries);free(e->slots);free(e);return rc;
}
