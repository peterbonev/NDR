#include "../src/ndr_incident_witness.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <inttypes.h>
#include <sched.h>

static const uint8_t sha[32]={1}, nonce[16]={2}, wrong_sha[32]={3}, wrong_nonce[16]={4};
static void identity_test(void){
    HfxWitnessBank b;HfxWitnessSnapshot s;uint64_t a,c,d,e;
    assert(hfx_w_init(&b,4,8,sha,nonce));
    assert(hfx_w_open(&b,1,2,7,1,100,&a)&&a==1);
    assert(hfx_w_observe(&b,1,2,7,1,109));
    assert(hfx_w_read_active(&b,1,2,7,1,sha,nonce,&s));
    assert(s.first_ns==100&&s.last_ns==109&&s.state==HFX_W_OPEN);
    assert(hfx_w_contains(&s,100,110)&&!hfx_w_contains(&s,101,110)&&!hfx_w_contains(&s,100,109));
    assert(!hfx_w_read_active(&b,1,2,7,1,wrong_sha,nonce,&s)&&!s.id);
    assert(!hfx_w_read_active(&b,1,2,7,1,sha,wrong_nonce,&s)&&!s.id);
    assert(!hfx_w_read_active(&b,1,2,8,1,sha,nonce,&s)&&!s.id);
    assert(!hfx_w_read_active(&b,1,2,7,2,sha,nonce,&s)&&!s.id);
    assert(!hfx_w_read(&b,a,1,2,7,1,sha,nonce,HFX_W_CLOSED,&s));
    assert(hfx_w_open(&b,2,1,1,1,105,&c)&&c==2);
    assert(hfx_w_read_active(&b,2,1,1,1,sha,nonce,&s)&&s.id==c);
    assert(hfx_w_close(&b,2,1,1,1));
    assert(hfx_w_close(&b,1,2,7,1));
    assert(!hfx_w_read_active(&b,1,2,7,1,sha,nonce,&s));
    assert(hfx_w_open(&b,1,2,7,2,200,&d)&&d==3);
    assert(hfx_w_observe(&b,1,2,7,2,220));
    assert(hfx_w_read(&b,a,1,2,7,1,sha,nonce,HFX_W_CLOSED,&s)&&s.last_ns==109);
    assert(!hfx_w_read(&b,d,1,2,7,1,sha,nonce,HFX_W_OPEN,&s));
    assert(hfx_w_read_active(&b,1,2,7,2,sha,nonce,&s)&&s.id==d);
    assert(!hfx_w_contains(&s,100,110)&&hfx_w_contains(&s,190,221));
    assert(hfx_w_close(&b,1,2,7,2));
    assert(hfx_w_open(&b,1,2,8,1,300,&e)&&e==4);
    assert(!hfx_w_read_active(&b,1,2,7,2,sha,nonce,&s));
    assert(hfx_w_read(&b,d,1,2,7,2,sha,nonce,HFX_W_CLOSED,&s)&&s.last_ns==220);
    hfx_w_destroy(&b);
    puts("PASS identity, half-open interval, two targets, two epochs, generation reuse, stale/wrong source and run denial");
}
static void fail_test(void){
    HfxWitnessBank b;HfxWitnessSnapshot s;uint64_t id;
    assert(!hfx_w_init(&b,1,1,(uint8_t[32]){0},nonce));
    assert(hfx_w_init(&b,1,1,sha,nonce));
    assert(hfx_w_open(&b,0,2,1,1,10,&id));assert(hfx_w_close(&b,0,2,1,1));
    assert(!hfx_w_open(&b,0,2,1,2,20,&id)&&!id&&!hfx_w_ready(&b));
    assert(!hfx_w_read(&b,1,0,2,1,1,sha,nonce,HFX_W_CLOSED,&s));hfx_w_destroy(&b);
    assert(hfx_w_init(&b,1,3,sha,nonce));assert(hfx_w_open(&b,0,2,1,1,10,&id));
    assert(hfx_w_observe(&b,0,2,1,1,20));assert(!hfx_w_observe(&b,0,2,1,1,19));
    assert(!hfx_w_read_active(&b,0,2,1,1,sha,nonce,&s));hfx_w_destroy(&b);
    assert(hfx_w_init(&b,1,3,sha,nonce));assert(hfx_w_open(&b,0,2,1,1,10,&id));
    assert(hfx_w_close(&b,0,2,1,1));assert(!hfx_w_open(&b,0,2,1,3,20,&id));hfx_w_destroy(&b);
    assert(hfx_w_init(&b,1,3,sha,nonce));assert(hfx_w_open(&b,0,2,1,1,10,&id));
    assert(!hfx_w_open(&b,0,2,1,2,20,&id));hfx_w_destroy(&b);
    assert(hfx_w_init(&b,1,3,sha,nonce));assert(hfx_w_open(&b,0,2,1,1,10,&id));
    assert(hfx_w_close(&b,0,2,1,1));assert(!hfx_w_open(&b,0,2,1,2,10,&id));hfx_w_destroy(&b);
    puts("PASS capacity exhaustion, nonmonotone timestamp, skipped epoch, double opening, overlapping endpoints fail closed");
}
#define N 20000u
typedef struct {HfxWitnessBank b;atomic_uint_fast64_t hint;atomic_bool done,first_read;uint64_t reads;} Race;
static void *reader(void *arg){
    Race *r=arg;HfxWitnessSnapshot s;
    do{
        uint64_t ep=atomic_load(&r->hint);
        if(ep&&hfx_w_read_active(&r->b,0,2,1,ep,sha,nonce,&s)){
            assert(s.id==ep&&s.epoch==ep&&s.first_ns==ep*10&&s.last_ns>=ep*10&&s.last_ns<=ep*10+2);
            r->reads++;
            if(ep==1)atomic_store(&r->first_read,true);
        }
        if(ep>1&&hfx_w_read(&r->b,ep-1,0,2,1,ep-1,sha,nonce,HFX_W_CLOSED,&s)){
            assert(s.last_ns==(ep-1)*10+2);r->reads++;
        }
    }while(!atomic_load(&r->done));
    return NULL;
}
static void race_test(void){
    Race r={0};atomic_init(&r.hint,0);atomic_init(&r.done,false);atomic_init(&r.first_read,false);
    assert(hfx_w_init(&r.b,1,N,sha,nonce));pthread_t t;assert(!pthread_create(&t,NULL,reader,&r));
    for(uint64_t ep=1;ep<=N;ep++){
        uint64_t id;assert(hfx_w_open(&r.b,0,2,1,ep,ep*10,&id)&&id==ep);
        atomic_store(&r.hint,ep);
        if(ep==1)while(!atomic_load(&r.first_read))sched_yield(); /* test barrier only */
        assert(hfx_w_observe(&r.b,0,2,1,ep,ep*10+1));
        assert(hfx_w_observe(&r.b,0,2,1,ep,ep*10+2));assert(hfx_w_close(&r.b,0,2,1,ep));
    }
    atomic_store(&r.done,true);assert(!pthread_join(t,NULL));
    HfxWitnessSnapshot s;
    for(uint64_t ep=1;ep<=N;ep++)assert(hfx_w_read(&r.b,ep,0,2,1,ep,sha,nonce,HFX_W_CLOSED,&s)&&s.last_ns==ep*10+2);
    printf("PASS %u append-only epochs, concurrent reader accepted snapshots=%" PRIu64 ", all closed lookups exact\n",N,r.reads);
    assert(r.reads>0);hfx_w_destroy(&r.b);
}
int main(void){identity_test();fail_test();race_test();return 0;}
