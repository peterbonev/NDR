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
    DecodeFn fn[]={decode_vlan,candidate_decode,fast_decode,direct_decode};
    for(unsigned i=0;i<4;i++)(void)run(fn[i]);
    for(unsigned k=0;k<12;k++){double ns[4];uint64_t sums[4];for(unsigned j=0;j<4;j++){unsigned i=(k+j)%4;ns[i]=run(fn[i]);sums[i]=sink;}assert(sums[0]==sums[1]&&sums[0]==sums[2]&&sums[0]==sums[3]);printf("trial=%u baseline_ns=%.3f canonical_ns=%.3f fast_ns=%.3f direct_ns=%.3f checksum=%llu\n",k,ns[0],ns[1],ns[2],ns[3],(unsigned long long)sums[0]);}
    return 0;
}
