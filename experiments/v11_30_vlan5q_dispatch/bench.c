#define _POSIX_C_SOURCE 200809L
#define main test_main
#include "test.c"
#undef main
#define N 4096u
#define REPS 400u
static uint8_t frames[N][256];static size_t sizes[N];static unsigned dl[N];
static volatile uint64_t sink;
typedef bool (*DecodeFn)(const uint8_t *,size_t,unsigned,PacketRecord *,const HfxVlanRx *);
static double run(DecodeFn fn){
    struct timespec a,b;uint64_t sum=0;clock_gettime(CLOCK_MONOTONIC,&a);
    for(unsigned k=0;k<REPS;k++)for(unsigned i=0;i<N;i++){PacketRecord p={0};bool ok=fn(frames[i],sizes[i],dl[i],&p,NULL);sum+=ok+p.protocol+p.sport+p.dport+p.vlan.count+p.src[0]+p.dst[0];}
    clock_gettime(CLOCK_MONOTONIC,&b);sink=sum;
    return ((b.tv_sec-a.tv_sec)*1e9+(b.tv_nsec-a.tv_nsec))/(N*REPS);
}
int main(void){
    const unsigned d[]={1,113,276,101};for(unsigned i=0;i<N;i++){dl[i]=d[i%4];unsigned v=(i&4)?6:4;unsigned p=(i&8)?6:17;sizes[i]=make(frames[i],dl[i],i%5,v,p,v==6?(i/16)%5:0,i%2);}
    (void)run(decode_vlan);(void)run(candidate_decode);
    for(unsigned k=0;k<7;k++){double a,b;uint64_t x,y;if(k%2==0){a=run(decode_vlan);x=sink;b=run(candidate_decode);y=sink;}else{b=run(candidate_decode);y=sink;a=run(decode_vlan);x=sink;}assert(x==y);printf("trial=%u baseline_ns=%.3f candidate_ns=%.3f checksum=%llu\n",k,a,b,(unsigned long long)x);}
    return 0;
}
