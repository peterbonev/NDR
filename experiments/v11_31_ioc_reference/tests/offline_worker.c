#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
/* Actual native PacketRecord blob; VLAN declarations copied from native ABI. */
#define HFX_VLAN_MAX 4u
typedef struct { uint16_t tpid, tci; bool auxiliary; } HfxVlanTag;
typedef struct { uint8_t count; HfxVlanTag tag[HFX_VLAN_MAX]; } HfxVlanStack;
typedef struct { uint64_t namespace_id; uint8_t count; uint16_t tpid[HFX_VLAN_MAX],vid[HFX_VLAN_MAX]; } HfxVlanDomain;
typedef enum { HFX_VLAN_OK=0,HFX_VLAN_SHORT,HFX_VLAN_DEPTH,HFX_VLAN_RESERVED,HFX_VLAN_DLT,HFX_VLAN_AUX_UNKNOWN,HFX_VLAN_NON_IP } HfxVlanStatus;
#include "packet_record_i40r.h"
#include "ndr_ioc_offline_worker.h"
#include <pthread.h>
#include <unistd.h>
static void *screen(void*v){NrScreen*s=v;PacketRecord p={.original_capture_ns=15000000000ULL,.sequence=1,.ip_version=4,.protocol=6,.src={192,0,2,1},.dst={198,51,100,2},.sport=1234,.dport=80,.have_ports=1};
 for(unsigned i=0;i<10003;i++){p.sequence=i+1;p.vlan_status=HFX_VLAN_OK;p.src[3]=1;p.original_capture_ns=15000000000ULL;bool ep=true;switch(i%5){case 0:break;case 1:p.src[3]=3;break;case 2:p.vlan_status=HFX_VLAN_NON_IP;break;case 3:ep=false;break;case 4:p.original_capture_ns=21000000000ULL;break;}nr_feed(s,&p,ep,1);memset(&p.src,0,sizeof p.src);p.src[0]=192;p.src[1]=0;p.src[2]=2;}
 nr_screen_close(s);assert(s->count[NI_CANDIDATE]==2001&&s->count[NI_MISS]==4001&&s->count[NI_SKIP]==2001&&s->count[NI_HOLD]==2000&&!s->errors);return NULL;}
int main(void){uint32_t cap[7]={128,128,128,128,128,128,128};uint8_t k[]={4,192,0,2,1},d[32]={1};hr_store*h=hr_open("offline.bin",1,1<<22,cap);assert(h&&hr_begin(h)&&hr_add(h,1,k,sizeof k,1,1,10,20,1,d)&&hr_end(h,1));NrScreen q={0};assert(!nr_screen_open(&q,h,1));assert(hr_begin(h)&&hr_add(h,1,k,sizeof k,1,2,10,20,0,d)&&hr_end(h,1));hr_close(h);h=hr_open_history("offline.bin",1<<22,cap,1);assert(h&&!nr_screen_open(&q,h,2));NrScreen s[4]={0};pthread_t t[4];for(unsigned i=0;i<4;i++){assert(nr_screen_open(&s[i],h,1));assert(!pthread_create(&t[i],NULL,screen,&s[i]));}for(unsigned i=0;i<4;i++)assert(!pthread_join(t[i],NULL));hr_close(h);assert(!unlink("offline.bin"));puts("PASS four candidate-only worker screens, 40012 metadata inputs, 8004 candidates, 16004 misses, 8004 skips, 8000 holds, historical generation pinned, zero errors");return 0;}
