#define _POSIX_C_SOURCE 200809L
#include "ndr_packet_arena.h"
#include "ndr_sort_key.h"
#include "ndr_ioc_offline_worker.h"
#include "ndr_stream_frontier.h"
#include "ndr_rank_admission.h"
#include <openssl/sha.h>
static _Atomic uint64_t hash_calls;
static unsigned char *counted(const unsigned char*p,size_t n,unsigned char*d){atomic_fetch_add(&hash_calls,1);return SHA256(p,n,d);}
#define NDR_EVIDENCE_HASH counted
#include "ndr_evidence_integrity.h"
#include <assert.h>
#include <fcntl.h>
#include <sched.h>
#include <inttypes.h>
#define CAPACITY 1024u
#define FRAMES 64u
#define SOURCES 4u
#define N 20000u
#define BATCH 32u
#define W 64u
#define PRODUCERS 4u
_Static_assert(W<=FRAMES&&W<=CAPACITY,"head capacity protected");
static HfxPacketArena packets;
static HfxFramePool frames;
static HfxSortArena dirs[4];
static XiEntry identities[CAPACITY]; /* slot lease protects sidecar */
static uint64_t ranks[CAPACITY];
static int fds[SOURCES];
static XiScan scans[SOURCES];
static hr_store*history;
static unsigned shards;
static atomic_uint_fast64_t retired,retries;
static XiRankGate gate;
static XiRankCell cells[W];
static NdrEvidenceSeal seals[CAPACITY];
static XiIndex x;
static unsigned mode,producers;
static NdrEvidenceMode evidence_mode;
static atomic_bool blocked;
static _Atomic uint64_t produced, cold, normal_bytes, checked, gap;
static uint64_t windows[]={10*HFX_WM_SECOND,15*HFX_WM_SECOND};
static XiFrontView view_now(void){
    uint64_t low=atomic_load(&gate.reclaimed),p=xi_rank_advance(&gate,false);XiEntry e={0};
    if(p)assert(xi_read(fileno(x.out),p-1,&e));
    return (XiFrontView){.rank=p,.event=e.ns,.windows={windows[0],windows[1]},.pressure=p-low>=W,.terminal=p==N?1u:0u};
}
static uint8_t originals[10][256];
static uint32_t lengths[10];
static const NbClass classes[10]={NB_FULL_FLOW,NB_FULL_FLOW,NB_FULL_FLOW,NB_FULL_FLOW,NB_POLICY_HOLD,NB_FULL_FLOW,NB_FULL_FLOW,NB_FULL_FLOW,NB_POLICY_HOLD,NB_NON_IP};
static void journal(const char *path){uint32_t caps[7]={64,64,64,64,64,64,64};uint8_t ip[]={4,192,0,2,1},ip6[]={6,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},ep[]={4,192,0,2,8,1,187},d[32]={1};hr_store*s=hr_open(path,1,1<<20,caps);assert(s&&hr_begin(s)&&hr_add(s,1,ip,sizeof ip,1,1,10,20,1,d)&&hr_add(s,1,ip6,sizeof ip6,1,1,10,20,1,d)&&hr_add(s,2,ep,sizeof ep,1,1,10,20,1,d)&&hr_end(s,1));hr_close(s);history=hr_open_history(path,1<<20,caps,1);assert(history);}
static void finish(Slot*s,NdrSlotToken t,unsigned ix,bool cleanup){uint64_t rank=ranks[ix];unsigned sh=s->r.shard;uint64_t token=s->r.frame_offset;uint64_t bit=UINT64_C(1)<<(ix%64);assert(atomic_fetch_and(&hfx_sort_bits(&dirs[sh],0)[ix/64],~bit)&bit);assert(hfx_fp_drop(&frames,token));assert(hfx_packet_release(&packets,ix,t,false)==NS_OK);atomic_fetch_add(&retired,1);if(cleanup)atomic_fetch_add(&cold,1);else assert(xi_rank_retire(&gate,rank));}
typedef struct {unsigned track,shard;uint64_t count,wire,hash,last,elig[5],ioc[4];} Lane;
static void *consumer(void *arg){Lane*w=arg;NrScreen screen={0};hfx_fp_active=&frames;if(!w->track)assert(nr_screen_open(&screen,history,1));
 if(mode==1||mode==3){while(!atomic_load(&gate.aborted))sched_yield();}
 for(;;){if(atomic_load(&gate.aborted))break;XiFrontView view=view_now();bool complete=view.terminal!=0;NdrSortKey keys[BATCH];unsigned n=0;
  for(unsigned word=0;word<dirs[w->shard].bitmap_words;word++){uint64_t bits=atomic_load(&hfx_sort_bits(&dirs[w->shard],0)[word]);while(bits){unsigned b=(unsigned)__builtin_ctzll(bits),ix=word*64+b;bits&=bits-1;Slot*s=&hfx_packet_slots(&packets)[ix];NdrSlotToken t;if(ns_pin(&s->lease,&t)!=NS_OK)continue;uint64_t v=atomic_load(&s->lease.word);if(s->r.shard==w->shard&&xi_front_eligible(view,w->track,ranks[ix],s->r.event_order_ns)!=XI_WAIT&&!ns_track(v,w->track))ndr_key_offer(keys,&n,BATCH,(NdrSortKey){s->r.event_order_ns,ranks[ix],t,ix});NdrSlotResult r=ns_unpin(&s->lease,t);assert(r==NS_OK||r==NS_FINALIZE);if(r==NS_FINALIZE)finish(s,t,ix,false);}}
  if(!n){if(complete)break;sched_yield();continue;}qsort(keys,n,sizeof keys[0],ndr_key_cmp);
  for(unsigned j=0;j<n;j++){if(atomic_load(&gate.aborted))break;NdrSortKey k=keys[j];unsigned ix=k.index;Slot*s=&hfx_packet_slots(&packets)[ix];assert(ns_claim(&s->lease,k.token,w->track)==NS_OK);const PacketRecord*p=&s->r;XiEntry e=identities[ix];assert(k.sequence==ranks[ix]&&k.sequence>w->last&&p->sequence==e.ordinal&&p->source_capture==e.source&&p->source_section==e.section&&p->source_interface==e.iface&&p->original_capture_ns==e.ns&&s->raw_source_offset==e.offset&&p->frame_dlt==e.dlt&&p->wire_bytes==e.wire);w->last=k.sequence;w->count++;w->wire+=e.wire;w->hash=w->hash*UINT64_C(1099511628211)+k.sequence;XiEligibility why=xi_front_eligible(view,w->track,k.sequence,p->event_order_ns);assert(why!=XI_WAIT);w->elig[why]++;
   uint8_t got[256];unsigned fi=(unsigned)((e.ordinal-1)%10);assert(e.cap==lengths[fi]&&hfx_ref_pread(HFX_FP_VFD,got,e.cap,(off_t)p->frame_offset)==(ssize_t)e.cap&&!memcmp(got,originals[fi],e.cap));assert(ndr_evidence_verify(&seals[ix],evidence_mode,got,e.cap));atomic_fetch_add(&checked,1);if(mode==2&&!w->track&&k.sequence==1)xi_rank_abort(&gate);assert(nb_class(&s->verdict,k.token)==classes[(e.ordinal-1)%10]);if(!w->track)nr_feed(&screen,p,nb_endpoint(&s->verdict,k.token),e.source+1);NdrSlotResult r=ns_complete(&s->lease,k.token,w->track);assert(r==NS_OK||r==NS_FINALIZE);if(r==NS_FINALIZE)finish(s,k.token,ix,false);
  }
 }
 if(!w->track){nr_screen_close(&screen);assert(!screen.errors&&!screen.used);memcpy(w->ioc,screen.count,sizeof w->ioc);}return NULL;
}
static void *producer(void*arg){unsigned lane=*(unsigned*)arg;
 for(uint64_t rank=lane+1;rank<=N;rank+=producers){
  XiRankResult rr;while((rr=xi_rank_claim(&gate,rank))==XI_RANK_WAIT){atomic_store(&blocked,true);atomic_fetch_add(&retries,1);sched_yield();}
  if(rr==XI_RANK_STOP)break;
  assert(rr==XI_RANK_OK);
  if(mode==1&&rank==1){while(!atomic_load(&blocked))sched_yield();assert(!atomic_load(&gate.published));xi_rank_abort(&gate);break;}
  XiEntry e;assert(xi_read(fileno(x.out),rank-1,&e));uint8_t raw[256];assert(xi_checked_read(fds[e.source],&scans[e.source],&e,raw,sizeof raw));
  NdrSlotToken t;int index;uint64_t frame;
  for(;;){if(atomic_load(&gate.aborted))return NULL;HfxPacketAlloc a=hfx_packet_try(&packets,&t,&index);assert(a!=HFX_PA_ERROR);if(a==HFX_PA_OK){frame=hfx_fp_store(&frames,raw,e.cap);if(frame)break;assert(hfx_packet_release(&packets,(unsigned)index,t,true)==NS_OK);}atomic_fetch_add(&retries,1);sched_yield();}
  unsigned ix=(unsigned)index;Slot*s=&hfx_packet_slots(&packets)[ix];s->r=(PacketRecord){.sequence=e.ordinal,.source_capture=(uint16_t)e.source,.source_section=e.section,.source_interface=(uint16_t)e.iface,.original_capture_ns=e.ns,.event_order_ns=e.ns,.frame_offset=frame,.frame_caplen=e.cap,.frame_dlt=(uint16_t)e.dlt,.frame_ref_valid=1,.frame_mem_ref=1};s->raw_source_offset=e.offset;s->verdict=nb_full(t,&s->r,raw,e.cap,e.cap,e.wire,e.dlt,e.source+1);identities[ix]=e;ranks[ix]=rank;
  assert(ndr_evidence_seal(&seals[ix],evidence_mode,raw,e.cap));
  unsigned sh=nz_shard(&s->verdict,t,(uint64_t)s->r.src[3]+s->r.dst[3]+s->r.sport+s->r.dport,rank,shards);s->r.shard=(uint8_t)sh;
  if(rank%31==1)sched_yield();
  assert(!(atomic_fetch_or(&hfx_sort_bits(&dirs[sh],0)[ix/64],UINT64_C(1)<<(ix%64))&(UINT64_C(1)<<(ix%64))));assert(ns_publish(&s->lease,t)==NS_OK);
  atomic_fetch_add(&produced,1);atomic_fetch_add(&normal_bytes,e.wire);if(rank>atomic_load(&gate.published)+1)atomic_fetch_add(&gap,1);assert(xi_rank_publish(&gate,rank));
 }return NULL;
}
int main(int argc,char**argv){assert(argc==8);mode=(unsigned)atoi(argv[4]);unsigned sparse=(unsigned)atoi(argv[5]);evidence_mode=(NdrEvidenceMode)atoi(argv[6]);producers=(unsigned)atoi(argv[7]);assert(mode<=3&&sparse<=1&&producers>=1&&producers<=4&&evidence_mode<=NDR_FAST);char original[512];assert(snprintf(original,sizeof original,"%s/mixed.pcap",argv[1])>0);int fixture=open(original,O_RDONLY);assert(fixture>=0);uint64_t at=24;for(unsigned i=0;i<10;i++){uint8_t head[16];assert(hfx_pf_read(fixture,head,16,at));lengths[i]=hfx_pf32(head+8,true);assert(lengths[i]<=256&&hfx_pf_read(fixture,originals[i],lengths[i],at+16));at+=16+lengths[i];}close(fixture);shards=(unsigned)atoi(argv[3]);assert(shards==1||shards==4);assert(xi_init(&x,2048,4,NULL));FILE*h=tmpfile();assert(h);uint64_t wire=0;for(unsigned i=0;i<SOURCES;i++){char path[512];assert(snprintf(path,sizeof path,"%s/source%u.cap",argv[1],i)>0);fds[i]=open(path,O_RDONLY);assert(fds[i]>=0&&xi_scan(fds[i],i,windows,&x,h,&scans[i]));assert(scans[i].normal==5000&&scans[i].held==2);wire+=scans[i].wire;}assert(xi_finish(&x)&&x.count==N&&xi_rank_init(&gate,cells,W,N));assert(!fflush(h)&&!fseeko(h,0,SEEK_SET));uint64_t held_bytes=0;for(unsigned i=0;i<8;i++){XiHold z;uint8_t raw[256];assert(fread(&z,sizeof z,1,h)==1&&xi_hold_valid(&z,SOURCES)&&z.e.source==i/2&&z.e.ordinal==5001+i%2&&z.mask==(i%2?3u:1u)&&z.e.section==(z.e.source%2?1u:0u)&&z.e.iface==0&&z.e.dlt==1&&z.e.cap==lengths[i%2]);assert(xi_checked_read(fds[z.e.source],&scans[z.e.source],&z.e,raw,sizeof raw)&&!memcmp(raw,originals[i%2],z.e.cap));held_bytes+=z.e.wire;}assert(fgetc(h)==EOF&&!ferror(h));for(unsigned i=0;i<SOURCES;i++)assert(xi_source_same(fds[i],&scans[i]));journal(argv[2]);assert(ndr_evidence_prepare(evidence_mode));assert(hfx_packet_init(&packets,CAPACITY)&&hfx_fp_init(&frames,FRAMES));for(unsigned i=0;i<shards;i++)assert(hfx_sort_init(&dirs[i],CAPACITY));Lane lanes[2][4]={0};pthread_t th[2][4];for(unsigned t=0;t<2;t++)for(unsigned j=0;j<shards;j++){lanes[t][j].track=t;lanes[t][j].shard=j;assert(!pthread_create(&th[t][j],NULL,consumer,&lanes[t][j]));}
 pthread_t pp[PRODUCERS];unsigned ids[PRODUCERS];for(unsigned j=0;j<producers;j++){ids[j]=j;assert(!pthread_create(&pp[j],NULL,producer,&ids[j]));}
 if(mode==3){while(!atomic_load(&blocked)||xi_rank_advance(&gate,false)<W)sched_yield();assert(atomic_load(&frames.free_count)==0&&atomic_load(&frames.live_blocks)==FRAMES);assert(!hfx_fp_store(&frames,originals[0],lengths[0]));xi_rank_abort(&gate);}
 for(unsigned j=0;j<producers;j++)assert(!pthread_join(pp[j],NULL));
 uint64_t visits[2]={0},elig[2][5]={{0}},ioc[4]={0};
 for(unsigned t=0;t<2;t++)for(unsigned j=0;j<shards;j++){assert(!pthread_join(th[t][j],NULL));Lane*w=&lanes[t][j];visits[t]+=w->count;for(unsigned k=0;k<5;k++)elig[t][k]+=w->elig[k];for(unsigned k=0;k<4;k++)ioc[k]+=w->ioc[k];}
 if(mode){assert(atomic_load(&gate.aborted)&&!xi_rank_complete(&gate));if(mode==1)assert(!atomic_load(&gate.published));
  for(unsigned ix=0;ix<CAPACITY;ix++){Slot*s=&hfx_packet_slots(&packets)[ix];uint64_t l=atomic_load(&s->lease.word);if(ns_phase(l)==NS_FREE)continue;assert(ns_phase(l)==NS_LIVE&&!(l&NS_PIN_MASK));NdrSlotToken t={ns_gen(l)};for(unsigned k=0;k<2;k++)if(!ns_track(l,k)){assert(ns_claim(&s->lease,t,k)==NS_OK);NdrSlotResult r=ns_complete(&s->lease,t,k);assert(r==NS_OK||r==NS_FINALIZE);if(r==NS_FINALIZE){finish(s,t,ix,true);break;}}}
 }else{assert(xi_rank_complete(&gate)&&atomic_load(&produced)==N&&atomic_load(&normal_bytes)+held_bytes==wire);uint64_t exp_ioc[4]={0},exp_count[4]={0},exp_wire[4]={0},exp_hash[4]={0};for(uint64_t r=1;r<=N;r++){XiEntry e;uint8_t raw[256];assert(xi_read(fileno(x.out),r-1,&e)&&xi_checked_read(fds[e.source],&scans[e.source],&e,raw,sizeof raw));PacketRecord p={0};NdrSlotToken token={1};NzVerdict v=nb_full(token,&p,raw,e.cap,e.cap,e.wire,e.dlt,e.source+1);unsigned sh=nz_shard(&v,token,(uint64_t)p.src[3]+p.dst[3]+p.sport+p.dport,r,shards);exp_count[sh]++;exp_wire[sh]+=e.wire;exp_hash[sh]=exp_hash[sh]*UINT64_C(1099511628211)+r;unsigned fi=(unsigned)((e.ordinal-1)%10);unsigned status=fi==9?NI_SKIP:(fi==4||fi==8)?NI_HOLD:((fi==0||fi==1||fi==2||fi==5)&&e.ns>=10*HFX_WM_SECOND&&e.ns<20*HFX_WM_SECOND)?NI_CANDIDATE:NI_MISS;exp_ioc[status]++;}assert(!memcmp(exp_ioc,ioc,sizeof ioc));for(unsigned t=0;t<2;t++)for(unsigned j=0;j<shards;j++)assert(lanes[t][j].count==exp_count[j]&&lanes[t][j].wire==exp_wire[j]&&lanes[t][j].hash==exp_hash[j]);if(sparse)assert(elig[0][XI_WINDOW]&&elig[1][XI_WINDOW]);else assert(elig[0][XI_PRESSURE]&&elig[1][XI_PRESSURE]);}
 assert(atomic_load(&checked)==visits[0]+visits[1]);assert(atomic_load(&hash_calls)==(evidence_mode==NDR_FORENSIC?1+atomic_load(&produced)+atomic_load(&checked):0));assert(atomic_load(&retired)==atomic_load(&produced)&&hfx_packet_pool_clean(&packets)&&atomic_load(&frames.free_count)==FRAMES&&!atomic_load(&frames.live_blocks));
 for(unsigned j=0;j<shards;j++){for(unsigned w=0;w<dirs[j].bitmap_words;w++)assert(!atomic_load(&hfx_sort_bits(&dirs[j],0)[w]));hfx_sort_end(&dirs[j]);}for(unsigned i=0;i<SOURCES;i++){assert(xi_source_same(fds[i],&scans[i]));close(fds[i]);}
 printf("mode=%u sparse=%u shards=%u producers=%u forensic=%u published=%"PRIu64" retired=%"PRIu64" cold=%"PRIu64" visits=%"PRIu64",%"PRIu64" hashes=%"PRIu64" gap=%"PRIu64" window=%"PRIu64",%"PRIu64" pressure=%"PRIu64",%"PRIu64" peak=%"PRIuFAST64" held=8 bytes=%"PRIu64" result=%s\n",mode,sparse,shards,producers,evidence_mode==NDR_FORENSIC,atomic_load(&produced),atomic_load(&retired),atomic_load(&cold),visits[0],visits[1],atomic_load(&hash_calls),atomic_load(&gap),elig[0][XI_WINDOW],elig[1][XI_WINDOW],elig[0][XI_PRESSURE],elig[1][XI_PRESSURE],atomic_load(&frames.peak_blocks),atomic_load(&normal_bytes),mode?"DISCARD":"COMPLETE");xi_close(&x);fclose(h);hfx_fp_destroy(&frames);hfx_packet_end(&packets);hr_close(history);return 0;}
