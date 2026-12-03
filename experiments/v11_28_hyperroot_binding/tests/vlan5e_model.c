/* Reduced VLAN.5e recycling candidate. Includes frozen 5d arena/key primitives. */
#define main vlan5d_previous_main
#include "vlan5d_model.c"
#undef main
#define SW (KW+3u)
#define EW 6u
#define TARGET_TTL UINT64_C(617000000000)
#define SOURCE_TTL UINT64_C(60000000000)
#define SG KW
#define SP (KW+1u)
#define SL (KW+2u)
#define HG 5u
struct Pool;
typedef struct {struct Pool *pool; Ref r; unsigned worker; uint64_t serial;} Token;
typedef struct {Ref r; uint64_t serial; bool held;} Held;
typedef struct Pool {Arena structural,hot; unsigned stride; uint64_t ttl; Held held[W];} Pool;
static void init_extended(Arena *a,unsigned roots,unsigned words){
    assert(roots&&roots+W<=MASK+1&&words&&words<=WAYS*SW);
    a->roots=roots;a->words=words;a->root=calloc(roots,sizeof *a->root);
    a->node=calloc((size_t)(roots+W)*words,sizeof *a->node);assert(a->root&&a->node);
    for(unsigned i=0;i<roots;i++)atomic_init(&a->root[i],i);
    for(size_t i=0;i<(size_t)(roots+W)*words;i++)atomic_init(&a->node[i],0);
    for(unsigned i=0;i<W;i++)a->spare[i]=roots+i;
    assert(atomic_is_lock_free(a->root)&&atomic_is_lock_free(a->node));
}
static void pool_init(Pool *p,unsigned buckets,unsigned stride){
    assert(stride==1||stride==3);memset(p,0,sizeof *p);p->stride=stride;
    p->ttl=stride==3?TARGET_TTL:SOURCE_TTL;
    init_extended(&p->structural,buckets,WAYS*SW);init_extended(&p->hot,buckets*WAYS*stride,EW);
}
static void pool_end(Pool *p){for(unsigned w=0;w<W;w++)assert(!p->held[w].held);ownership(&p->structural);ownership(&p->hot);destroy(&p->structural);destroy(&p->hot);}
static bool valid(Pool *p,unsigned worker,Token t){
    if(worker>=W||t.worker!=worker||t.pool!=p||!t.serial)return false;
    Held *h=&p->held[worker];return h->held&&h->serial==t.serial&&h->r.slot==t.r.slot&&h->r.generation==t.r.generation;
}
/* Caller has a stable structural snapshot with zero pins for this way.
 * A new pin changes the bucket root. Any concurrent hot write requires a
 * pin, so the final structural CAS invalidates stale eligibility decisions. */
static bool recyclable(Pool *p,unsigned slot,const uint64_t *way,uint64_t ns){
    if(!way[SG]||way[SP]||way[SG]==UINT64_MAX)return false;
    uint64_t latest=way[SL],v[EW];
    for(unsigned j=0;j<p->stride;j++){
        read_state(&p->hot,slot*p->stride+j,v);
        if(v[HG]!=way[SG])continue;
        if(v[ACTIVE])return false;
        if(v[LAST]>latest)latest=v[LAST];
    }
    return ns>latest&&ns-latest>p->ttl;
}
static Status acquire(Pool *p,unsigned worker,Key k,uint64_t ns,Token *out){
    if(worker>=W||p->held[worker].held)return STALE;
    Held *held=&p->held[worker];if(held->serial==UINT64_MAX)return EXHAUSTED;
    Arena *a=&p->structural;unsigned b=bucket(a,k);uint64_t v[WAYS*SW];
    for(;;){uint64_t root=read_state(a,b,v);unsigned hit=WAYS,empty=WAYS,old=WAYS;
        for(unsigned j=0;j<WAYS;j++){
            uint64_t *x=v+j*SW;
            if(x[SG]&&!memcmp(x,k.w,sizeof k.w)){hit=j;break;}
            if(!x[SG]&&empty==WAYS)empty=j;
        }
        if(hit==WAYS&&empty==WAYS)for(unsigned j=0;j<WAYS;j++)if(recyclable(p,b*WAYS+j,v+j*SW,ns)){old=j;break;}
        unsigned way=hit!=WAYS?hit:empty!=WAYS?empty:old;
        if(way==WAYS){if(atomic_load(&a->root[b])!=root)continue;return FULL;}
        /* Reserve one structural version for each outstanding pin release,
         * plus two for this acquisition and its release. Fail closed near wrap. */
        uint64_t pins=0;for(unsigned j=0;j<WAYS;j++)pins+=(unsigned)__builtin_popcountll(v[j*SW+SP]);
        if(VMAX-(root>>16)<pins+2)return EXHAUSTED;
        uint64_t *x=v+way*SW,bit=UINT64_C(1)<<worker;
        if(hit==WAYS){uint64_t gen=x[SG]+1;memset(x,0,SW*sizeof *x);memcpy(x,k.w,sizeof k.w);x[SG]=gen;}
        assert(!(x[SP]&bit));x[SP]|=bit;if(ns>x[SL])x[SL]=ns;
        if(publish(a,b,worker,root,v)){
            held->r=(Ref){b*WAYS+way,x[SG]};held->held=true;held->serial++;
            *out=(Token){p,held->r,worker,held->serial};return OK;
        }
    }
}
static Status release(Pool *p,unsigned worker,Token t){
    if(!valid(p,worker,t))return STALE;
    Arena *a=&p->structural;unsigned b=t.r.slot/WAYS,way=t.r.slot%WAYS;uint64_t v[WAYS*SW];
    for(;;){uint64_t root=read_state(a,b,v),*x=v+way*SW,bit=UINT64_C(1)<<worker;
        assert(x[SG]==t.r.generation&&(x[SP]&bit));
        assert((root>>16)<VMAX);x[SP]&=~bit;
        if(publish(a,b,worker,root,v)){p->held[worker].held=false;return OK;}
    }
}
/* Lazy generation reset. No former-generation writer survives the structural
 * handoff: release ends the sole worker token and recycling requires no pins.
 * A new generation begins with zero state, not the previous alarm/counters. */
static Status operate(Pool *p,unsigned worker,Token t,unsigned vector,Op op,uint64_t epoch,uint64_t ns,uint64_t gap,uint64_t bytes){
    if(!valid(p,worker,t)||vector>=p->stride||(op==ADD?p->stride!=1:p->stride!=3))return STALE;
    Arena *a=&p->hot;unsigned i=t.r.slot*p->stride+vector;uint64_t v[EW];
    for(;;){uint64_t root=read_state(a,i,v);
        if(v[HG]>t.r.generation)return STALE;
        if(v[HG]<t.r.generation){memset(v,0,sizeof v);v[HG]=t.r.generation;}
        if(op!=ADD&&v[EPOCH]!=epoch)return STALE;
        if(op==OPEN){if(v[ACTIVE]||ns<v[LAST])return STALE;if(v[EPOCH]==UINT64_MAX)return EXHAUSTED;v[EPOCH]++;v[ACTIVE]=1;v[LAST]=ns;}
        else if(op==RECOVER){if(!v[ACTIVE])return STALE;if(ns<=v[LAST]||ns-v[LAST]<=gap)return UNCHANGED;v[ACTIVE]=0;}
        else if(op==OBSERVE){if(!v[ACTIVE])return STALE;if(ns<=v[LAST])return UNCHANGED;v[LAST]=ns;}
        else if(op==ADD){if(v[COUNT]==UINT64_MAX||UINT64_MAX-v[BYTES]<bytes)return EXHAUSTED;v[COUNT]++;v[BYTES]+=bytes;if(ns>v[LAST])v[LAST]=ns;}
        else return STALE;
        if((root>>16)==VMAX)return EXHAUSTED;
        if(publish(a,i,worker,root,v))return OK;
    }
}
static Status inspect(Pool *p,unsigned worker,Token t,unsigned vector,uint64_t v[EW]){
    if(!valid(p,worker,t)||vector>=p->stride)return STALE;
    read_state(&p->hot,t.r.slot*p->stride+vector,v);
    if(v[HG]!=t.r.generation){memset(v,0,EW*sizeof *v);v[HG]=t.r.generation;}
    return OK;
}
typedef struct {Pool target,source; atomic_bool registered[W];} Pair;
static void pair_init(Pair *p,unsigned buckets){pool_init(&p->target,buckets,3);pool_init(&p->source,buckets,1);for(unsigned i=0;i<W;i++)atomic_init(&p->registered[i],false);}
static bool register_worker(Pair *p,unsigned w){if(w>=W)return false;bool no=false;return atomic_compare_exchange_strong(&p->registered[w],&no,true);}
static void unregister_worker(Pair *p,unsigned w){assert(w<W&&atomic_load(&p->registered[w])&&!p->target.held[w].held&&!p->source.held[w].held);atomic_store(&p->registered[w],false);}
static void pair_end(Pair *p){for(unsigned w=0;w<W;w++)assert(!atomic_load(&p->registered[w]));pool_end(&p->target);pool_end(&p->source);}
static Status target_acquire(Pair *p,unsigned w,Key k,uint64_t ns,Token *out){if(w>=W||!atomic_load(&p->registered[w]))return STALE;return acquire(&p->target,w,k,ns,out);}
static Status target_release(Pair *p,unsigned w,Token t){if(w>=W||p->source.held[w].held)return STALE;return release(&p->target,w,t);}
static Status source_acquire(Pair *p,unsigned w,Token target,const uint8_t ip[16],uint64_t ns,Token *out){if(!valid(&p->target,w,target))return STALE;return acquire(&p->source,w,source_key(target.r,ip,4,17,53),ns,out);}
static Status source_add(Pair *p,unsigned w,Token target,Token source,uint64_t ns,uint64_t bytes){if(!valid(&p->target,w,target))return STALE;return operate(&p->source,w,source,0,ADD,0,ns,0,bytes);}
static Token get(Pool *p,unsigned w,Key k,uint64_t ns){Token t;assert(acquire(p,w,k,ns,&t)==OK);return t;}
static void drop(Pool *p,unsigned w,Token t){assert(release(p,w,t)==OK);}
static void ttl_and_generations(void){
    Pair p;pair_init(&p,1);assert(register_worker(&p,0)&&!register_worker(&p,0));uint8_t ip[16]={192,0,2,1};uint64_t v[EW];Token t,s,n;
    assert(target_acquire(&p,0,key(200),1,&t)==OK);assert(source_acquire(&p,0,t,ip,1,&s)==OK);
    assert(source_add(&p,0,t,s,2,200)==OK);assert(target_release(&p,0,t)==STALE);drop(&p.source,0,s);assert(target_release(&p,0,t)==OK);
    for(unsigned j=1;j<WAYS;j++){n=get(&p.target,0,key(200+j),TARGET_TTL+10);drop(&p.target,0,n);}
    assert(acquire(&p.target,0,key(300),TARGET_TTL+1,&n)==FULL);
    assert(acquire(&p.target,0,key(300),TARGET_TTL+2,&n)==OK&&n.r.slot==t.r.slot&&n.r.generation==2);
    assert(operate(&p.target,0,t,0,OPEN,0,TARGET_TTL+2,0,0)==STALE);
    assert(source_acquire(&p,0,n,ip,TARGET_TTL+2,&s)==OK);assert(inspect(&p.source,0,s,0,v)==OK&&!v[COUNT]);
    assert(source_add(&p,0,n,s,TARGET_TTL+2,300)==OK);assert(inspect(&p.source,0,s,0,v)==OK&&v[COUNT]==1&&v[BYTES]==300);
    drop(&p.source,0,s);drop(&p.target,0,n);unregister_worker(&p,0);pair_end(&p);
    Pool q;pool_init(&q,1,1);Token old=get(&q,0,key(200),1);assert(operate(&q,0,old,0,ADD,0,2,0,10)==OK);drop(&q,0,old);
    for(unsigned j=1;j<WAYS;j++){n=get(&q,0,key(200+j),SOURCE_TTL+10);drop(&q,0,n);}
    assert(acquire(&q,0,key(300),SOURCE_TTL+2,&n)==FULL);n=get(&q,0,key(300),SOURCE_TTL+3);
    assert(n.r.slot==old.r.slot&&n.r.generation==2&&inspect(&q,0,n,0,v)==OK&&!v[COUNT]);
    assert(operate(&q,0,old,0,ADD,0,SOURCE_TTL+4,0,10)==STALE);drop(&q,0,n);pool_end(&q);
    puts("PASS independent TTL boundaries; target/source generation reset and stale token rejection");
}
static void active_and_pin(void){Pool p;pool_init(&p,1,3);Token t=get(&p,0,key(200),1),n;
    for(unsigned j=1;j<WAYS;j++){n=get(&p,1,key(200+j),TARGET_TTL+10);drop(&p,1,n);}
    assert(acquire(&p,1,key(300),TARGET_TTL+2,&n)==FULL);
    assert(operate(&p,0,t,2,OPEN,0,2,0,0)==OK);drop(&p,0,t);
    assert(acquire(&p,1,key(300),TARGET_TTL+3,&n)==FULL);
    n=get(&p,1,key(200),TARGET_TTL+4);assert(operate(&p,1,n,2,RECOVER,1,TARGET_TTL+4,2,0)==OK);drop(&p,1,n);
    assert(acquire(&p,1,key(300),TARGET_TTL+5,&n)==FULL);
    n=get(&p,1,key(300),2*TARGET_TTL+20);assert(n.r.generation==2);drop(&p,1,n);pool_end(&p);puts("PASS pins, active vector and latest activity prevent recycle");}
typedef struct {Pool *p; Key k; unsigned worker; uint64_t ns; Status status; Token t;} RecycleJob;
static void *recycle_worker(void *arg){RecycleJob *j=arg;hook=pause_hook;j->status=acquire(j->p,j->worker,j->k,j->ns,&j->t);if(j->status==OK)drop(j->p,j->worker,j->t);return NULL;}
static void forced_recycling(void){Pool p;pool_init(&p,1,3);Token t=get(&p,0,key(200),1),n;drop(&p,0,t);
    for(unsigned j=1;j<WAYS;j++){n=get(&p,0,key(200+j),TARGET_TTL+10);drop(&p,0,n);}
    pthread_t th;assert(!pthread_barrier_init(&paused,NULL,2));RecycleJob j={.p=&p,.k=key(300),.worker=1,.ns=TARGET_TTL+2};assert(!pthread_create(&th,NULL,recycle_worker,&j));meet(&paused);
    n=get(&p,0,key(200),TARGET_TTL+2);drop(&p,0,n);meet(&paused);assert(!pthread_join(th,NULL));assert(!pthread_barrier_destroy(&paused));assert(j.status==FULL);
    /* Stall recycler before publication; another worker replaces the same way. */
    assert(!pthread_barrier_init(&paused,NULL,2));j=(RecycleJob){.p=&p,.k=key(300),.worker=1,.ns=2*TARGET_TTL+20};assert(!pthread_create(&th,NULL,recycle_worker,&j));meet(&paused);
    n=get(&p,0,key(300),j.ns);assert(n.r.generation==2);drop(&p,0,n);meet(&paused);assert(!pthread_join(th,NULL));assert(!pthread_barrier_destroy(&paused));assert(j.status==OK&&j.t.r.slot==n.r.slot&&j.t.r.generation==n.r.generation);pool_end(&p);
    puts("PASS suspended recycler loses to refresh; competing recycler progresses, canonical generation");}
typedef struct {Pair *p;unsigned w,loops;pthread_barrier_t *bar;} WorkE;
static void *batch_worker(void *arg){WorkE *j=arg;Pair *p=j->p;unsigned w=j->w;Token t,s;uint8_t ip[16]={192,0,2,1};assert(register_worker(p,w));meet(j->bar);
    assert(target_acquire(p,w,key(200),1,&t)==OK);assert(source_acquire(p,w,t,ip,1,&s)==OK);
    for(unsigned i=0;i<j->loops;i++)assert(source_add(p,w,t,s,2,200)==OK);
    drop(&p->source,w,s);assert(target_release(p,w,t)==OK);unregister_worker(p,w);return NULL;}
static void batch(unsigned n,unsigned loops){Pair p;pair_init(&p,2);pthread_barrier_t bar;pthread_t th[W];WorkE jobs[W];assert(!pthread_barrier_init(&bar,NULL,n));
    for(unsigned w=0;w<n;w++){jobs[w]=(WorkE){&p,w,loops,&bar};assert(!pthread_create(&th[w],NULL,batch_worker,&jobs[w]));}
    for(unsigned w=0;w<n;w++)assert(!pthread_join(th[w],NULL));
    assert(!pthread_barrier_destroy(&bar));uint64_t v[WAYS*SW],h[EW],count=0,bytes=0;unsigned nt=0,ns=0;
    for(unsigned b=0;b<2;b++){read_state(&p.target.structural,b,v);for(unsigned k=0;k<WAYS;k++){nt+=!!v[k*SW+SG];assert(!v[k*SW+SP]);}read_state(&p.source.structural,b,v);for(unsigned k=0;k<WAYS;k++){ns+=!!v[k*SW+SG];assert(!v[k*SW+SP]);}}
    for(unsigned i=0;i<p.source.hot.roots;i++){read_state(&p.source.hot,i,h);count+=h[COUNT];bytes+=h[BYTES];}
    assert(nt==1&&ns==1&&count==(uint64_t)n*loops&&bytes==count*200);pair_end(&p);printf("PASS workers=%u batched observations=%" PRIu64 " bytes=%" PRIu64 "\n",n,count,bytes);}
static void turnover(unsigned rounds){Pool p;pool_init(&p,1,1);uint64_t count=0;
    for(unsigned r=0;r<rounds;r++)for(unsigned j=0;j<WAYS;j++){
        uint64_t ns=(uint64_t)r*(SOURCE_TTL+1)+1;Token t=get(&p,0,key(200+(r%2)*WAYS+j),ns);uint64_t v[EW];
        assert(t.r.generation==r+1);assert(inspect(&p,0,t,0,v)==OK&&!v[COUNT]);assert(operate(&p,0,t,0,ADD,0,ns,0,200)==OK);drop(&p,0,t);count++;
    }pool_end(&p);printf("PASS %" PRIu64 " admissions through continuous full-set turnover\n",count);}
static void exhaustion_e(void){Pool p;pool_init(&p,1,3);Token t,n;uint64_t v[WAYS*SW];read_state(&p.structural,0,v);
    atomic_store(&p.structural.root[0],(VMAX-2)<<16);t=get(&p,0,key(200),1);
    assert(acquire(&p,1,key(201),1,&n)==EXHAUSTED);drop(&p,0,t);assert(acquire(&p,0,key(200),1,&n)==EXHAUSTED);pool_end(&p);
    puts("PASS structural version exhaustion reserves existing pin release");}
typedef struct {Pool *p;Token t;Op op;uint64_t ns,epoch;Status rc;pthread_barrier_t *bar;} AlarmE;
static void *alarm_worker_e(void *arg){AlarmE *j=arg;meet(j->bar);j->rc=operate(j->p,j->t.worker,j->t,0,j->op,j->epoch,j->ns,2,0);return NULL;}
static void alarm_e(void){Pool p;pool_init(&p,1,3);Token t=get(&p,0,key(200),1),u=get(&p,1,key(200),1),other=get(&p,2,key(201),1);uint64_t v[EW];
    assert(operate(&p,2,other,0,OPEN,0,1,0,0)==OK);assert(operate(&p,0,t,1,OPEN,0,1,0,0)==OK);
    pthread_barrier_t bar;pthread_t th[2];uint64_t e=0;
    for(unsigned i=0;i<200;i++){
        uint64_t ns=10+10*i;assert(!pthread_barrier_init(&bar,NULL,2));
        AlarmE j[2]={{&p,t,OPEN,ns,e,STALE,&bar},{&p,u,OPEN,ns,e,STALE,&bar}};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&th[k],NULL,alarm_worker_e,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(th[k],NULL));
        assert(!pthread_barrier_destroy(&bar));assert((j[0].rc==OK&&j[1].rc==STALE)||(j[1].rc==OK&&j[0].rc==STALE));e++;
        assert(!pthread_barrier_init(&bar,NULL,2));j[0]=(AlarmE){&p,t,OBSERVE,ns+4,e,STALE,&bar};j[1]=(AlarmE){&p,u,RECOVER,ns+4,e,STALE,&bar};
        for(unsigned k=0;k<2;k++)assert(!pthread_create(&th[k],NULL,alarm_worker_e,&j[k]));
        for(unsigned k=0;k<2;k++)assert(!pthread_join(th[k],NULL));
        assert(!pthread_barrier_destroy(&bar));
        if(j[0].rc==OK){assert(j[1].rc==UNCHANGED);assert(operate(&p,0,t,0,RECOVER,e,ns+7,2,0)==OK);}else assert(j[0].rc==STALE&&j[1].rc==OK);
        assert(operate(&p,0,t,0,RECOVER,e-1,ns+100,2,0)==STALE);
        assert(inspect(&p,0,t,1,v)==OK&&v[ACTIVE]&&v[EPOCH]==1);assert(inspect(&p,2,other,0,v)==OK&&v[ACTIVE]&&v[EPOCH]==1);
    }
    drop(&p,0,t);drop(&p,1,u);drop(&p,2,other);pool_end(&p);puts("PASS 400 simultaneous double-open and observe/recover races; other VLAN/vector unaffected");}
typedef struct {Pool *p;unsigned w,rounds;pthread_barrier_t *bar;} TurnJob;
static void *turn_worker(void *arg){TurnJob *j=arg;Pool *p=j->p;unsigned w=j->w;uint64_t v[EW];
    for(unsigned r=0;r<j->rounds;r++){
        uint64_t ns=(uint64_t)r*(SOURCE_TTL+1)+1;meet(j->bar);
        Token t=get(p,w,key(200+(r%2)*WAYS+w),ns);assert(t.r.generation==r+1);
        assert(inspect(p,w,t,0,v)==OK&&!v[COUNT]);assert(operate(p,w,t,0,ADD,0,ns,0,200)==OK);drop(p,w,t);meet(j->bar);
    }return NULL;}
static void concurrent_turnover(void){Pool p;pool_init(&p,1,1);pthread_barrier_t bar;pthread_t th[WAYS];TurnJob j[WAYS];assert(!pthread_barrier_init(&bar,NULL,WAYS));
    for(unsigned w=0;w<WAYS;w++){j[w]=(TurnJob){&p,w,100,&bar};assert(!pthread_create(&th[w],NULL,turn_worker,&j[w]));}
    for(unsigned w=0;w<WAYS;w++)assert(!pthread_join(th[w],NULL));
    assert(!pthread_barrier_destroy(&bar));uint64_t v[WAYS*SW],h[EW];read_state(&p.structural,0,v);
    for(unsigned w=0;w<WAYS;w++){assert(v[w*SW+SG]==100&&!v[w*SW+SP]);read_state(&p.hot,w,h);assert(h[HG]==100&&h[COUNT]==1&&h[BYTES]==200);}
    pool_end(&p);puts("PASS 800 concurrent admissions across 100 full-set generations (8 workers)");}
int main(int argc,char **argv){unsigned loops=argc>1?(unsigned)strtoul(argv[1],NULL,10):500;assert(loops);keys();ttl_and_generations();active_and_pin();forced_recycling();turnover(1000);concurrent_turnover();alarm_e();exhaustion_e();for(unsigned n=2;n<=W;n*=2)batch(n,loops);
    printf("estimated arena memory=%zu bytes; hot stores=%u pin/unpin structural stores=%u each\n",2*mem(2048,WAYS*SW)+mem(16384*3,EW)+mem(16384,EW),EW,WAYS*SW);return 0;}
