#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <unistd.h>
#include "src/binding.h"
#include "src/ndr_service_history.h"
#include "src/ndr_pcapng_checked.h"
#define NS UINT64_C(1000000000)
#define FIRST UINT64_C(20000)
#define SECS 700u
#define CLASSES 7u
typedef struct {HfxHistory *h;const char *path;unsigned w;bool shared,ng,ok;NdrNgState state;NdrSlotLease lease;uint64_t count[4],track[2][4],bytes[2],rows;} Arg;
static const NbClass expected[CLASSES]={NB_FULL_FLOW,NB_FULL_FLOW,NB_ENDPOINT_ONLY,NB_NON_IP,NB_POLICY_HOLD,NB_POLICY_HOLD,NB_POLICY_HOLD};
static bool frame(void *v,const uint8_t *b,uint32_t cap,uint32_t wire,unsigned dlt,unsigned iface,uint64_t ns,uint64_t off){
    Arg *a=v;unsigned j=(unsigned)(a->rows%CLASSES);uint64_t sec=FIRST+a->rows/CLASSES+2*a->w;
    assert(ns==sec*NS&&dlt==1&&iface==0&&off>0&&cap<=128);uint8_t original[128];memcpy(original,b,cap);
    NdrSlotToken tok={0};assert(ns_reserve(&a->lease,&tok)==NS_OK);PacketRecord p={0};
    uint64_t domain=hfx_vlan_namespace(a->shared,false,(uint16_t)a->w,(uint16_t)iface,a->ng?(uint32_t)a->state.sections:0);
    NzVerdict z=nb_full(tok,&p,b,cap,cap,wire,dlt,domain);NbClass cls=nb_class(&z,tok);assert(cls==expected[j]);assert(nb_flow(&z,tok)==(j<2));assert(nb_l7(&z,tok)==(j<2));assert(nb_endpoint(&z,tok)==(j<3));assert(p.wire_bytes==wire&&p.captured_bytes==cap);assert(!memcmp(original,b,cap));
    if(j==5)assert(z.result.status==NX_FRAGMENT&&(z.permissions&NY_FRAGMENT_HOLD));
    if(j==6)assert(z.result.status==NX_MALFORMED);
    a->count[cls]++;if(nb_flow(&z,tok))hfx_history_account(a->h,a->w,&p,ns);
    assert(ns_publish(&a->lease,tok)==NS_OK);for(unsigned t=0;t<2;t++){assert(ns_claim(&a->lease,tok,t)==NS_OK);NbClass actual=nb_class(&z,tok);a->track[t][actual]++;if(actual==NB_FULL_FLOW)assert(hl_add(&a->bytes[t],p.wire_bytes));assert(ns_complete(&a->lease,tok,t)==(t?NS_FINALIZE:NS_OK));}
    assert(ns_recycle(&a->lease,tok)==NS_OK);assert(ns_claim(&a->lease,tok,0)==NS_DENY);NdrSlotToken stale={.generation=tok.generation+1};assert(!nb_flow(&z,stale)&&!nb_l7(&z,stale));a->rows++;return true;
}
/* Test harness classic PCAP reader (not the integrated engine reader). Native
 * PCAPNG uses the unchanged production checked parser. */
static bool pcap(FILE *f,Arg *a){uint8_t h[24],r[16],b[128];if(fread(h,1,24,f)!=24||ndr_ng32(h,true)!=0xa1b2c3d4u||ndr_ng32(h+20,true)!=1)return false;for(;;){size_t got=fread(r,1,16,f);if(!got)return !ferror(f);if(got!=16)return false;uint32_t sec=ndr_ng32(r,true),sub=ndr_ng32(r+4,true),cap=ndr_ng32(r+8,true),wire=ndr_ng32(r+12,true);off_t off=ftello(f);if(cap>sizeof b||cap>wire||sub>=1000000||off<0||fread(b,1,cap,f)!=cap)return false;if(!frame(a,b,cap,wire,1,0,sec*NS+sub*1000u,(uint64_t)off))return false;}}
static void *worker(void *v){Arg *a=v;FILE *f=fopen(a->path,"rb");assert(f);a->ng=strstr(a->path,".pcapng")!=NULL;assert(ns_init(&a->lease));a->ok=a->ng?ndr_ng_iterate(f,&a->state,frame,a):pcap(f,a);assert(!fclose(f));return NULL;}
int main(int argc,char **argv){assert(argc>=3&&argc<=10);unsigned n=(unsigned)argc-2;bool shared=atoi(argv[1])!=0;HfxHistory h={0};assert(hfx_history_init(&h,n));pthread_t th[8];Arg args[8]={0};for(unsigned w=0;w<n;w++){args[w]=(Arg){.h=&h,.path=argv[w+2],.w=w,.shared=shared};assert(!pthread_create(&th[w],NULL,worker,&args[w]));}
 uint64_t count[4]={0},track[2][4]={{0}},bytes[2]={0};for(unsigned w=0;w<n;w++){assert(!pthread_join(th[w],NULL));Arg *a=&args[w];assert(a->ok&&a->rows==SECS*CLASSES);if(a->ng)assert(a->state.packets==a->rows&&a->state.sections==1);for(unsigned k=0;k<4;k++){count[k]+=a->count[k];for(unsigned t=0;t<2;t++)track[t][k]+=a->track[t][k];}for(unsigned t=0;t<2;t++)bytes[t]+=a->bytes[t];}
 assert(count[0]==n*SECS&&count[1]==3*n*SECS&&count[2]==n*SECS&&count[3]==2*n*SECS);assert(nb_counts_complete(n*SECS*CLASSES,count,track));assert(bytes[0]==bytes[1]&&bytes[0]==(uint64_t)n*SECS*(60+80));assert(hfx_history_complete_bytes(&h,count[3],bytes[0]));assert(!hfx_history_complete_bytes(&h,count[3],bytes[0]+1));track[1][0]--;track[1][1]++;assert(!nb_counts_complete(n*SECS*CLASSES,count,track));
 uint64_t anchor=FIRST+SECS-1+2*(n-1);assert(hl_anchor(&h)==anchor);unsigned windows[5]={1,5,10,60,600};uint64_t checks=0;
 for(unsigned w=0;w<(shared?1:n);w++)for(unsigned j=0;j<2;j++)for(unsigned host=0;host<2;host++){HlKey k={.ver=4,.proto=j?6:17,.port=host?0:(uint16_t)(4242+j)};k.ip[0]=198;k.ip[1]=51;k.ip[2]=100;k.ip[3]=10;k.domain.namespace_id=hfx_vlan_namespace(shared,false,(uint16_t)w,0,args[w].ng?1:0);k.domain.count=j?2:1;k.domain.tpid[0]=j?0x88a8:0x8100;k.domain.vid[0]=j?200:100;if(j){k.domain.tpid[1]=0x8100;k.domain.vid[1]=101;}HlTotals tot;assert(hl_query(&h,host,&k,anchor,&tot));for(unsigned v=0;v<5;v++){uint64_t want=0;for(unsigned x=0;x<n;x++){if(!shared&&x!=w)continue;for(unsigned t=0;t<SECS;t++){uint64_t stamp=FIRST+2*x+t;if(stamp<=anchor&&anchor-stamp<windows[v])want++;}}assert(tot.v[v][0]==want&&tot.v[v][1]==want*(j?80:60)&&tot.v[v][2]==want*j&&tot.v[v][3]==0&&tot.v[v][4]==0&&tot.v[v][5]==0);checks++;}}
 printf("workers=%u shared=%u frames=%u full_flow=%llu full_flow_bytes=%llu window_checks=%llu PASS\n",n,shared,n*SECS*CLASSES,(unsigned long long)count[3],(unsigned long long)bytes[0],(unsigned long long)checks);hfx_history_destroy(&h);return 0;}
