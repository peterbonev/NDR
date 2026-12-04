#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <time.h>
#include <sys/resource.h>
#include "src/ndr_vlan.h"
#include "src/decoder/packet_record.h"
#include "src/ndr_service_history.h"
#define NS UINT64_C(1000000000)
#define FIRST UINT64_C(10000)
#define SPAN 640u
static PacketRecord records[HL_SERVICE],extra;
static HlKey key(const PacketRecord *p,bool host){HlKey k={.ver=p->ip_version,.proto=p->protocol,.domain=p->vlan_domain,.port=host?0:p->dport};memcpy(k.ip,p->dst,4);return k;}
static PacketRecord pkt(unsigned x){PacketRecord p={.ip_version=4,.protocol=6,.have_ports=1,.wire_bytes=64,.tcp_flags=2};p.dst[0]=10;p.dst[1]=(uint8_t)(x>>16);p.dst[2]=(uint8_t)(x>>8);p.dst[3]=(uint8_t)x;p.vlan_domain.count=1;p.vlan_domain.tpid[0]=0x8100;p.vlan_domain.vid[0]=100;return p;}
/* Select exactly eight distinct host keys per set and eight service keys per set. */
static void build(void){unsigned used[HL_HOST/HL_WAYS]={0},n=0;for(unsigned x=1;n<HL_HOST;x++){assert(x<1000000);PacketRecord p=pkt(x);HlKey k=key(&p,true);unsigned g=hl_hash(&k)%(HL_HOST/HL_WAYS);if(used[g]>=HL_WAYS)continue;used[g]++;for(unsigned j=0;j<2;j++){unsigned target=(2*n+j)%(HL_SERVICE/HL_WAYS);bool found=false;for(unsigned port=1;port<65536;port++){p.dport=(uint16_t)port;k=key(&p,false);if(hl_hash(&k)%(HL_SERVICE/HL_WAYS)==target){found=true;break;}}assert(found);p.wire_bytes=64+16*j;p.tcp_flags=j?18:2;records[2*n+j]=p;}n++;}extra=pkt(1000001);extra.dport=12345;}
typedef struct {HfxHistory *h;unsigned w;} Arg;
static void *worker(void *v){Arg *a=v;for(unsigned t=0;t<SPAN;t++)for(unsigned i=0;i<HL_SERVICE;i++)hfx_history_account(a->h,a->w,&records[i],(FIRST+t)*NS);return NULL;}
static double secs(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC,&t)==0);return t.tv_sec+t.tv_nsec/1e9;}
int main(int argc,char **argv){assert(argc==2);unsigned n=(unsigned)strtoul(argv[1],NULL,10);assert(n>=1&&n<=8);build();HfxHistory h={0};assert(hfx_history_init(&h,n));pthread_t th[8];Arg a[8];double start=secs();for(unsigned w=0;w<n;w++){a[w]=(Arg){&h,w};assert(!pthread_create(&th[w],NULL,worker,&a[w]));}for(unsigned w=0;w<n;w++)assert(!pthread_join(th[w],NULL));double elapsed=secs()-start;
 uint64_t count=(uint64_t)n*SPAN*HL_SERVICE,bytes=(uint64_t)n*SPAN*HL_HOST*144;assert(hfx_history_complete_bytes(&h,count,bytes));assert(!hfx_history_complete_bytes(&h,count,bytes+1));uint64_t anchor=FIRST+SPAN-1;assert(hl_anchor(&h)==anchor);
 /* Verify every scope across all workers, against a closed-form independent oracle. */
 unsigned windows[5]={1,5,10,60,600};uint64_t checks=0;
 for(unsigned w=0;w<n;w++)for(unsigned kind=0;kind<2;kind++){HlTable *t=kind?&h.lane[w].svc:&h.lane[w].host;for(unsigned i=0;i<t->cap;i++){HlScope *s=&t->scope[i];assert(s->used&&s->last==anchor);for(unsigned age=0;age<HL_RING;age++){HlBucket *b=&s->b[(anchor-age)%HL_RING];assert(b->epoch==anchor-age);assert(b->v[0]==(kind?1u:2u));assert(b->v[1]==(kind?64u+16u*(b->v[3]!=0):144u));assert(b->v[2]+b->v[3]==b->v[0]&&b->v[4]==0);checks++;}}}
 for(unsigned i=0;i<HL_SERVICE;i++)for(unsigned kind=0;kind<2;kind++){if(!kind&&i%2)continue;HlKey k=key(&records[i],!kind);HlTotals out;assert(hl_query(&h,!kind,&k,anchor,&out));for(unsigned j=0;j<5;j++){uint64_t base=(uint64_t)n*windows[j];assert(out.v[j][0]==base*(kind?1:2));assert(out.v[j][1]==base*(kind?records[i].wire_bytes:144));assert(out.v[j][2]==base*(kind?(i%2==0):1));assert(out.v[j][3]==base*(kind?(i%2==1):1));assert(out.v[j][4]==0&&out.v[j][5]==0);checks++;}}
 for(unsigned kind=0;kind<2;kind++){HlProfile top[8];unsigned unique;assert(hl_top(&h,!kind,anchor,top,&unique));assert(unique==(kind?HL_SERVICE:HL_HOST));for(unsigned j=0;j<8;j++)assert(top[j].totals.v[4][0]==(uint64_t)n*600*(kind?1:2));}
 struct rusage ru;assert(!getrusage(RUSAGE_SELF,&ru));printf("workers=%u accounted=%llu bytes=%llu scope_bucket_and_window_checks=%llu seconds=%.3f peak_rss_kib=%ld\n",n,(unsigned long long)count,(unsigned long long)bytes,(unsigned long long)checks,elapsed,ru.ru_maxrss);
 /* One overflow per lane on each path. Existing keys still count; then old scope recycling. */
 for(unsigned w=0;w<n;w++){hfx_history_account(&h,w,&extra,anchor*NS);assert(h.lane[w].host.miss==1&&h.lane[w].svc.miss==1);hfx_history_account(&h,w,&records[0],anchor*NS);assert(h.lane[w].host.packets==(uint64_t)SPAN*HL_SERVICE+1);assert(h.lane[w].svc.packets==(uint64_t)SPAN*HL_SERVICE+1);hfx_history_account(&h,w,&extra,(anchor+633)*NS);assert(h.lane[w].host.recycled==1&&h.lane[w].svc.recycled==1);}
 assert(!hfx_history_complete_bytes(&h,count+3*n,bytes+(uint64_t)n*(64+64+64)));HlKey k=key(&extra,true);HlTotals out;assert(hl_query(&h,true,&k,anchor+633,&out)&&out.v[4][0]==n);for(unsigned kind=0;kind<2;kind++){HlProfile top[8];unsigned unique;assert(hl_top(&h,!kind,anchor+633,top,&unique)&&unique==1);}hfx_history_destroy(&h);puts("PASS full capacity, ring rollover, five windows, common merge, overflow denial, existing-key continuity, expired-scope reuse");return 0;}
