#include <assert.h>
#include <stdio.h>
#include "binding.h"
int main(void){
    uint64_t checks=0;
    for(uint64_t a=0;a<8;a++)for(uint64_t b=0;b<8;b++)for(uint64_t c=0;c<8;c++)for(uint64_t d=0;d<8;d++){
        uint64_t counts[4]={a,b,c,d},tracks[2][4]={{a,b,c,d},{a,b,c,d}},n=a+b+c+d;
        assert(nb_counts_complete(n,counts,tracks));checks++;
        assert(!nb_counts_complete(n+1,counts,tracks));checks++;
        if(n){assert(!nb_counts_complete(n-1,counts,tracks));checks++;}
        for(unsigned t=0;t<2;t++)for(unsigned k=0;k<4;k++){
            tracks[t][k]++;assert(!nb_counts_complete(n,counts,tracks));checks++;tracks[t][k]--;
            if(tracks[t][k]){tracks[t][k]--;assert(!nb_counts_complete(n,counts,tracks));checks++;tracks[t][k]++;}
        }
        /* Aggregate-preserving misclassification must also be rejected. */
        for(unsigned t=0;t<2;t++)for(unsigned k=0;k<4;k++)if(tracks[t][k]){
            unsigned next=(k+1)%4;tracks[t][k]--;tracks[t][next]++;
            assert(!nb_counts_complete(n,counts,tracks));checks++;
            tracks[t][k]++;tracks[t][next]--;
        }
    }
    uint64_t large[4]={UINT64_MAX,0,0,0},tracks[2][4]={{UINT64_MAX,0,0,0},{UINT64_MAX,0,0,0}};
    assert(nb_counts_complete(UINT64_MAX,large,tracks));checks++;
    large[1]=tracks[0][1]=tracks[1][1]=1;
    assert(!nb_counts_complete(UINT64_MAX,large,tracks));checks++;
    printf("PASS conservation checks=%llu\n",(unsigned long long)checks);
}
