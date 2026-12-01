/* Native lock-free history qualification, separate from packet decoder tests. */
#define main ndr_v119_main
#include "../src/ndr_live_pools.c"
#undef main
#include <assert.h>
#include <pthread.h>

typedef struct {HfxHistory *h;unsigned count;uint64_t when;} StressArg;
static PacketRecord test_packet(uint16_t port){
    PacketRecord p={0};p.ip_version=4;p.protocol=6;
    p.dst[0]=10;p.dst[3]=2;p.src[0]=192;p.src[3]=1;
    p.sport=40000;p.dport=port;p.have_ports=1;p.tcp_flags=2;
    p.wire_bytes=80;return p;
}
static void *stress(void *data){
    StressArg *a=data;PacketRecord p=test_packet(443);
    for(unsigned i=0;i<a->count;i++)hfx_history_account(a->h,&p,a->when*SECOND_NS);
    return NULL;
}
int main(void){
    HfxHistory *h=calloc(1,sizeof *h);assert(h);
    assert(hfx_history_init(h));
    uint64_t sec=2000;
    for(unsigned i=0;i<3200;i++){
        PacketRecord p=test_packet((uint16_t)(1000+i));
        hfx_history_account(h,&p,sec*SECOND_NS);
    }
    assert(atomic_load(&h->host_packets)==3200);
    assert(atomic_load(&h->host_misses)==0);
    assert(atomic_load(&h->service_packets)+atomic_load(&h->service_misses)==3200);
    assert(atomic_load(&h->service_misses)>0); /* intentionally limited exact scopes */
    HfxHistKey parent={0};parent.ver=4;parent.proto=6;parent.ip[0]=10;parent.ip[3]=2;
    HfxHistScope *s=hfx_history_find(h,h->hosts,HFX_HIST_HOST_CAP,&parent,sec,true);assert(s);
    HfxHistTotals t=hfx_history_roll(s,true);
    assert(t.pkts[4]==3200);
    assert(t.pkts[0]==3200);
    assert(t.syn[4]==3200);
    assert(t.ports_est>2300.0 && t.ports_est<4100.0);
    hfx_history_release(s);
    /* Exactly 600 seconds later, sec=2000 is OUTSIDE the sliding 600s window. */
    for(unsigned i=0;i<30;i++){
        PacketRecord p=test_packet(443);hfx_history_account(h,&p,(sec+600)*SECOND_NS);
    }
    s=hfx_history_find(h,h->hosts,HFX_HIST_HOST_CAP,&parent,sec+600,true);assert(s);
    t=hfx_history_roll(s,true);
    assert(t.pkts[4]==30 && t.pkts[0]==30 && t.syn[4]==30);
    assert(t.ports_est>0.6 && t.ports_est<1.6);
    hfx_history_release(s);
    /* Four simultaneous producers, no lock-based handoff, all counted or
     * explicitly rejected as contention with no packet ID dependence. */
    StressArg a={.h=h,.count=12000,.when=sec+601};pthread_t workers[4];
    uint64_t old_host=atomic_load(&h->host_packets),old_hmiss=atomic_load(&h->host_misses);
    uint64_t old_svc=atomic_load(&h->service_packets),old_smiss=atomic_load(&h->service_misses);
    for(int i=0;i<4;i++)assert(pthread_create(&workers[i],NULL,stress,&a)==0);
    for(int i=0;i<4;i++)pthread_join(workers[i],NULL);
    assert(atomic_load(&h->host_packets)+atomic_load(&h->host_misses)-old_host-old_hmiss==48000);
    assert(atomic_load(&h->service_packets)+atomic_load(&h->service_misses)-old_svc-old_smiss==48000);
    /* Release key and ensure a new key in the same 4-way set can recycle a
     * stale scope. This must not reuse live scope memory or reset live refs. */
    HfxHistory *recycle=calloc(1,sizeof *recycle);assert(recycle);
    assert(hfx_history_init(recycle));
    uint16_t matching[5];unsigned n=0;
    uint64_t target_hash=0;
    for(uint32_t port=1;port<65535 && n<5;port++){
        HfxHistKey k=parent;k.port=(uint16_t)port;
        uint64_t slot=hfx_history_hash(&k)%(HFX_HIST_SVC_CAP/HFX_HIST_WAYS);
        if(port==1)target_hash=slot;
        if(slot==target_hash)matching[n++]=(uint16_t)port;
    }
    assert(n==5);
    for(int i=0;i<4;i++){
        PacketRecord p=test_packet(matching[i]);hfx_history_account(recycle,&p,sec*SECOND_NS);
    }
    PacketRecord last=test_packet(matching[4]);
    hfx_history_account(recycle,&last,(sec+1000)*SECOND_NS);
    assert(atomic_load(&recycle->recycled_services)>0);
    assert(atomic_load(&recycle->host_packets)==5);
    hfx_history_destroy(recycle);free(recycle);
    hfx_history_destroy(h);free(h);
    puts("HFX_HISTORY_LOCKFREE_FANOUT_600S_PASS");
    return 0;
}
