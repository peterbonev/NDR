#include "ioc_root.h"
#include <assert.h>
int main(int argc,char **argv){if(argc!=2)return 2;uint32_t caps[7]={64,64,64,64,64,64,64};uint8_t ip[]={4,192,0,2,1},ip6[]={6,0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},ep[]={4,192,0,2,8,1,187},d[32]={1};hr_store*s=hr_open(argv[1],1,1<<20,caps);assert(s&&hr_begin(s)&&hr_add(s,1,ip,sizeof ip,1,1,10,20,1,d)&&hr_add(s,1,ip6,sizeof ip6,1,1,10,20,1,d)&&hr_add(s,2,ep,sizeof ep,1,1,10,20,1,d)&&hr_end(s,1));hr_close(s);return 0;}
