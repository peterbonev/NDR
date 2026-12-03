/* VLAN.5c reduced offline concurrency candidate, C11; no network I/O. */
#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <assert.h>
#include <inttypes.h>
#define WAYS 8u
#define WORKERS 32u
#define NODES (2u*WORKERS+2u)
#define WORDS 10u
#define NONE UINT64_MAX
#define TTL UINT64_C(60000000000)
#define INDEX_MASK UINT64_C(255)
#define VER_MAX (UINT64_MAX>>8)
enum {K0,K1,K2,K3,GEN,LAST,EPOCH,ACTIVE,PINS,COUNT};
typedef uint64_t Key[4];
typedef struct {uint64_t w[WAYS][WORDS];} Snapshot;
typedef struct {atomic_bool used; _Atomic uint64_t w[WAYS][WORDS];} Node;
typedef struct {_Atomic uint64_t root; Node nodes[NODES];} Bucket;
typedef struct {unsigned slot; uint64_t gen,epoch,active;} Ref;
typedef enum {OK,STALE,FULL,EXHAUSTED,UNCHANGED} Status;
typedef enum {ADMIT,PIN,UNPIN,OBSERVE,OPEN,RECOVER,COUNT_UP} Op;
typedef struct {Op op; Key key; Ref ref; uint64_t ns,gap; bool pin;} Request;
static _Thread_local void (*before_publish)(void); /* test-only */
static void init(Bucket *b){
    atomic_init(&b->root,0);
    for(unsigned n=0;n<NODES;n++){
        atomic_init(&b->nodes[n].used,n==0);
        for(unsigned i=0;i<WAYS;i++)for(unsigned j=0;j<WORDS;j++)atomic_init(&b->nodes[n].w[i][j],0);
    }
}
static bool primitives(Bucket *b){return atomic_is_lock_free(&b->root)&&atomic_is_lock_free(&b->nodes[0].used)&&atomic_is_lock_free(&b->nodes[0].w[0][0]);}
/* Every field is atomic: a delayed reader may overlap reuse, but cannot
 * accept a mixed snapshot because the SC root version never repeats. */
static uint64_t read_snapshot(Bucket *b,Snapshot *s){
    for(;;){
        uint64_t r=atomic_load(&b->root);unsigned n=(unsigned)(r&INDEX_MASK);
        for(unsigned i=0;i<WAYS;i++)for(unsigned j=0;j<WORDS;j++)s->w[i][j]=atomic_load(&b->nodes[n].w[i][j]);
        if(atomic_load(&b->root)==r)return r;
    }
}
static int reserve(Bucket *b){
    for(unsigned n=0;n<NODES;n++){
        bool free=false;
        if(atomic_compare_exchange_strong(&b->nodes[n].used,&free,true))return (int)n;
    }
    return -1;
}
static bool keyeq(const uint64_t *w,const Key k){return w[GEN]!=0&&!memcmp(w,k,sizeof(Key));}
static Ref ref_of(const Snapshot *s,unsigned i){return (Ref){i,s->w[i][GEN],s->w[i][EPOCH],s->w[i][ACTIVE]};}
static Status apply(Snapshot *s,const Request *q,Ref *out){
    unsigned i=q->ref.slot;uint64_t *w;
    if(q->op==ADMIT){
        i=WAYS;
        for(unsigned j=0;j<WAYS;j++)if(keyeq(s->w[j],q->key)){i=j;break;}
        if(i==WAYS){
            for(unsigned j=0;j<WAYS;j++)if(!s->w[j][GEN]){i=j;break;}
            if(i==WAYS)for(unsigned j=0;j<WAYS;j++){
                w=s->w[j];
                if(w[GEN]!=UINT64_MAX&&!w[PINS]&&!w[ACTIVE]&&q->ns>w[LAST]&&q->ns-w[LAST]>q->gap){i=j;break;}
            }
            if(i==WAYS)return FULL;
            w=s->w[i];uint64_t gen=w[GEN]+1;
            memset(w,0,WORDS*sizeof *w);memcpy(w,q->key,sizeof(Key));w[GEN]=gen;
        }
        w=s->w[i];if(q->ns>w[LAST])w[LAST]=q->ns;
        if(q->pin){if(w[PINS]==UINT64_MAX)return EXHAUSTED;w[PINS]++;}
        *out=ref_of(s,i);return OK;
    }
    if(i>=WAYS)return STALE;
    w=s->w[i];if(!w[GEN]||w[GEN]!=q->ref.gen)return STALE;
    switch(q->op){
    case PIN: if(w[PINS]==UINT64_MAX)return EXHAUSTED;w[PINS]++;break;
    case UNPIN: if(!w[PINS])return STALE;w[PINS]--;break;
    case OBSERVE:
        if(w[EPOCH]!=q->ref.epoch||w[ACTIVE]!=q->ref.active)return STALE;
        if(q->ns<=w[LAST])return UNCHANGED;
        w[LAST]=q->ns;break;
    case OPEN:
        if(w[EPOCH]!=q->ref.epoch||q->ref.active||w[ACTIVE])return STALE;
        if(q->ns<w[LAST])return STALE;
        if(w[EPOCH]==UINT64_MAX)return EXHAUSTED;
        w[EPOCH]++;w[ACTIVE]=1;w[LAST]=q->ns;break;
    case RECOVER:
        if(w[EPOCH]!=q->ref.epoch||!q->ref.active||!w[ACTIVE])return STALE;
        if(q->ns<=w[LAST]||q->ns-w[LAST]<=q->gap)return UNCHANGED;
        w[ACTIVE]=0;break;
    case COUNT_UP:
        if(w[COUNT]==UINT64_MAX)return EXHAUSTED;
        w[COUNT]++;if(q->ns>w[LAST])w[LAST]=q->ns;break;
    default: return STALE;
    }
    *out=ref_of(s,i);return OK;
}
/* Each operation owns at most one unpublished node or one detached old node.
 * With <= WORKERS non-reentrant callers, NODES leaves spare capacity. A failed
 * root CAS implies some competing successful publication. No owner wait. */
static Status transact(Bucket *b,const Request *q,Ref *out){
    for(;;){
        Snapshot s;Ref next={0};uint64_t old=read_snapshot(b,&s);
        Status status=apply(&s,q,&next);if(status!=OK)return status;
        if((old>>8)==VER_MAX)return EXHAUSTED;
        int n=reserve(b);if(n<0)continue; /* contended scan, retry */
        for(unsigned i=0;i<WAYS;i++)for(unsigned j=0;j<WORDS;j++)atomic_store(&b->nodes[n].w[i][j],s.w[i][j]);
        uint64_t newer=(((old>>8)+1)<<8)|(unsigned)n;
        if(before_publish){void (*hook)(void)=before_publish;before_publish=NULL;hook();}
        if(atomic_compare_exchange_strong(&b->root,&old,newer)){
            atomic_store(&b->nodes[old&INDEX_MASK].used,false);*out=next;return OK;
        }
        atomic_store(&b->nodes[n].used,false);
    }
}
static Ref admit(Bucket *b,uint64_t id,uint64_t ns,bool pin){
    Ref r;Request q={.op=ADMIT,.key={id,100,200,4},.ns=ns,.gap=TTL,.pin=pin};assert(transact(b,&q,&r)==OK);return r;
}
static Status action(Bucket *b,Op op,Ref r,uint64_t ns,uint64_t gap,Ref *out){Request q={.op=op,.ref=r,.ns=ns,.gap=gap};return transact(b,&q,out);}
static Ref lookup(Bucket *b,unsigned i){Snapshot s;read_snapshot(b,&s);return ref_of(&s,i);}
static uint64_t value(Bucket *b,unsigned i,unsigned field){Snapshot s;read_snapshot(b,&s);return s.w[i][field];}
static void check_pool(Bucket *b){unsigned used=0;for(unsigned i=0;i<NODES;i++)used+=atomic_load(&b->nodes[i].used);assert(used==1);}
static void lifecycle(void){
    Bucket b;init(&b);assert(primitives(&b));Ref r=admit(&b,1,1,false),a,z,newer;
    assert(action(&b,OPEN,r,2,0,&a)==OK&&a.epoch==1&&a.active);
    assert(action(&b,OBSERVE,a,11,0,&z)==OK);
    assert(action(&b,RECOVER,a,12,2,&z)==UNCHANGED);
    assert(action(&b,RECOVER,a,14,2,&z)==OK&&!z.active);
    assert(action(&b,OPEN,z,15,0,&newer)==OK&&newer.epoch==2);
    assert(action(&b,RECOVER,a,100,2,&z)==STALE);
    assert(action(&b,OBSERVE,a,100,0,&z)==STALE);
    assert(action(&b,OPEN,r,100,0,&z)==STALE);
    assert(lookup(&b,r.slot).active&&value(&b,r.slot,LAST)==15);
    check_pool(&b);puts("PASS exact timestamp, epoch-fenced observation/recovery/reopen");
}
static void generation(void){
    Bucket t,s;init(&t);init(&s);Ref a=admit(&t,1,1,true),x;
    for(unsigned i=2;i<=WAYS;i++)admit(&t,i,TTL+10,false);
    Request q={.op=ADMIT,.key={9,100,200,4},.ns=TTL+2,.gap=TTL};
    assert(transact(&t,&q,&x)==FULL);
    Request src={.op=ADMIT,.key={a.slot,a.gen,77,5},.ns=1,.gap=TTL};Ref sa,sb;
    assert(transact(&s,&src,&sa)==OK);
    assert(action(&t,UNPIN,a,0,0,&x)==OK);
    assert(transact(&t,&q,&x)==OK&&x.slot==a.slot&&x.gen==a.gen+1);
    assert(action(&t,PIN,a,0,0,&a)==STALE);
    src.key[1]=x.gen;src.ns=2;assert(transact(&s,&src,&sb)==OK&&sb.slot!=sa.slot);
    assert(value(&s,sb.slot,COUNT)==0);check_pool(&t);check_pool(&s);
    puts("PASS pin blocks recycling, stale generation rejected, source history isolated");
}
typedef struct {Bucket *b,*s;pthread_barrier_t *bar;unsigned id,loops;} Job;
static void meet(pthread_barrier_t *b){int x=pthread_barrier_wait(b);assert(x==0||x==PTHREAD_BARRIER_SERIAL_THREAD);}
static void *worker(void *arg){Job *j=arg;meet(j->bar);
    for(unsigned i=0;i<j->loops;i++){
        Ref t=admit(j->b,42,10,true),z;
        Request q={.op=ADMIT,.key={t.slot,t.gen,77,5},.ns=10,.gap=TTL};Ref s;
        assert(transact(j->s,&q,&s)==OK);
        assert(action(j->s,COUNT_UP,s,10,0,&z)==OK);
        assert(action(j->b,UNPIN,t,0,0,&z)==OK);
    }
    return NULL;
}
static void stress(unsigned n,unsigned loops){
    Bucket b,s;init(&b);init(&s);pthread_barrier_t bar;pthread_t th[WORKERS];Job j[WORKERS];assert(!pthread_barrier_init(&bar,NULL,n));
    for(unsigned i=0;i<n;i++){j[i]=(Job){&b,&s,&bar,i,loops};assert(!pthread_create(&th[i],NULL,worker,&j[i]));}
    for(unsigned i=0;i<n;i++)assert(!pthread_join(th[i],NULL));
    assert(!pthread_barrier_destroy(&bar));Snapshot t,u;read_snapshot(&b,&t);read_snapshot(&s,&u);
    unsigned nt=0,ns=0;uint64_t count=0;
    for(unsigned i=0;i<WAYS;i++){nt+=!!t.w[i][GEN];ns+=!!u.w[i][GEN];count+=u.w[i][COUNT];assert(!t.w[i][PINS]);}
    assert(nt==1&&ns==1&&count==(uint64_t)n*loops);check_pool(&b);check_pool(&s);
    printf("PASS workers=%u observations=%" PRIu64 " unique_target=%u unique_source=%u\n",n,count,nt,ns);
}
typedef struct {Bucket *b;pthread_barrier_t *bar;Ref r;Op op;uint64_t ns;Status result;} Race;
static void *race_worker(void *arg){Race *j=arg;Ref out;meet(j->bar);j->result=action(j->b,j->op,j->r,j->ns,2,&out);return NULL;}
static void alarm_race(void){
    Bucket b;init(&b);Ref a=admit(&b,1,1,false),r,z;pthread_barrier_t bar;pthread_t t[2];
    assert(action(&b,OPEN,a,2,0,&r)==OK);
    for(unsigned i=0;i<200;i++){
        uint64_t base=value(&b,r.slot,LAST),fresh=base+10;
        assert(!pthread_barrier_init(&bar,NULL,2));
        Race j[2]={{&b,&bar,r,OBSERVE,fresh,STALE},{&b,&bar,r,RECOVER,fresh,STALE}};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&t[k],NULL,race_worker,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(t[k],NULL));
        assert(!pthread_barrier_destroy(&bar));
        if(j[0].result==OK){assert(j[1].result==UNCHANGED&&lookup(&b,r.slot).active);assert(action(&b,RECOVER,r,fresh+3,2,&z)==OK);}
        else {assert(j[0].result==STALE&&j[1].result==OK&&!lookup(&b,r.slot).active);z=lookup(&b,r.slot);}
        assert(action(&b,OPEN,z,fresh+4,0,&r)==OK);
    }
    check_pool(&b);puts("PASS 200 concurrent observe/recover/reopen races");
}
static pthread_barrier_t paused;
static void stall_hook(void){meet(&paused);meet(&paused);}
static void *stalled(void *arg){Bucket *b=arg;before_publish=stall_hook;admit(b,42,10,false);return NULL;}
static void stall_progress(void){
    Bucket b;init(&b);pthread_t th;assert(!pthread_barrier_init(&paused,NULL,2));
    assert(!pthread_create(&th,NULL,stalled,&b));meet(&paused);
    Ref r=admit(&b,42,10,false),z;
    for(unsigned i=0;i<1000;i++)assert(action(&b,COUNT_UP,r,10,0,&z)==OK);
    meet(&paused);assert(!pthread_join(th,NULL));assert(!pthread_barrier_destroy(&paused));
    Snapshot s;read_snapshot(&b,&s);unsigned count=0;for(unsigned i=0;i<WAYS;i++)count+=!!s.w[i][GEN];
    assert(count==1&&s.w[r.slot][COUNT]==1000);check_pool(&b);
    puts("PASS stalled pre-publication worker; 1000 competing commits; one identity");
}
static void opening_race(void){
    Bucket b;init(&b);Ref a=admit(&b,1,1,false),z;
    Request q={.op=ADMIT,.key={1,100,201,4},.ns=1,.gap=TTL};Ref other;
    assert(transact(&b,&q,&other)==OK&&a.slot!=other.slot);
    assert(action(&b,OPEN,other,2,0,&z)==OK);other=z;
    pthread_barrier_t bar;pthread_t t[2];
    for(unsigned i=0;i<200;i++){
        uint64_t now=10u+10u*i;
        assert(!pthread_barrier_init(&bar,NULL,2));
        Race j[2]={{&b,&bar,a,OPEN,now,STALE},{&b,&bar,a,OPEN,now,STALE}};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&t[k],NULL,race_worker,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(t[k],NULL));
        assert(!pthread_barrier_destroy(&bar));
        assert((j[0].result==OK&&j[1].result==STALE)||(j[1].result==OK&&j[0].result==STALE));
        Ref active=lookup(&b,a.slot);assert(active.active&&active.epoch==a.epoch+1);
        assert(action(&b,RECOVER,active,now+3,2,&a)==OK&&!a.active);
        assert(lookup(&b,other.slot).active&&lookup(&b,other.slot).epoch==other.epoch);
    }
    check_pool(&b);puts("PASS 200 concurrent double-open races; second VLAN unaffected");
}
static void *recycle_job(void *arg){
    Bucket *b=arg;before_publish=stall_hook;Ref r;
    Request q={.op=ADMIT,.key={9,100,200,4},.ns=TTL+2,.gap=TTL};
    assert(transact(b,&q,&r)==FULL);return NULL;
}
static void stale_recycle(void){
    Bucket b;init(&b);Ref a=admit(&b,1,1,false),z;
    for(unsigned i=2;i<=WAYS;i++)admit(&b,i,TTL+10,false);
    pthread_t th;assert(!pthread_barrier_init(&paused,NULL,2));
    assert(!pthread_create(&th,NULL,recycle_job,&b));meet(&paused);
    assert(action(&b,OBSERVE,a,TTL+2,0,&z)==OK);
    meet(&paused);assert(!pthread_join(th,NULL));assert(!pthread_barrier_destroy(&paused));
    assert(lookup(&b,a.slot).gen==a.gen&&value(&b,a.slot,LAST)==TTL+2);
    check_pool(&b);puts("PASS stale recycle CAS loses to fresh observation; full bucket preserved");
}
static void cross_domain(void){
    Bucket b;init(&b);Ref a=admit(&b,1,1,false),z;
    Request q={.op=ADMIT,.key={1,100,201,4},.ns=1,.gap=TTL};Ref other;
    assert(transact(&b,&q,&other)==OK&&a.slot!=other.slot);
    assert(action(&b,OPEN,other,2,0,&z)==OK);other=z;
    pthread_barrier_t bar;pthread_t t[2];
    for(unsigned i=0;i<200;i++){
        uint64_t now=10u+10u*i;
        assert(!pthread_barrier_init(&bar,NULL,2));
        Race j[2]={{&b,&bar,a,OPEN,now,STALE},{&b,&bar,other,RECOVER,now,STALE}};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&t[k],NULL,race_worker,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(t[k],NULL));
        assert(!pthread_barrier_destroy(&bar));
        assert(j[0].result==OK&&j[1].result==OK);
        Ref active=lookup(&b,a.slot),closed=lookup(&b,other.slot);
        assert(active.active&&!closed.active&&active.epoch==a.epoch+1&&closed.epoch==other.epoch);
        assert(action(&b,RECOVER,active,now+3,2,&a)==OK);
        assert(action(&b,OPEN,closed,now+4,0,&other)==OK);
    }
    check_pool(&b);puts("PASS 200 simultaneous cross-VLAN open/recover races");
}
int main(int argc,char **argv){
    unsigned loops=argc>1?(unsigned)strtoul(argv[1],NULL,10):1000;assert(loops>0);
    lifecycle();generation();alarm_race();opening_race();stall_progress();stale_recycle();cross_domain();for(unsigned n=2;n<=WORKERS;n*=2)stress(n,loops);
    puts("PASS VLAN.5c reduced candidate");return 0;
}
