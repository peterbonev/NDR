#include "ndr_ioc.h"
#include <string.h>
int ni_open(ni_worker *w,hr_store *s){if(!w||!s||w->store)return 0;int id=hr_reader_acquire(s);if(id<0)return 0;w->store=s;w->reader=id;return 1;}
void ni_close(ni_worker *w){if(w&&w->store){hr_reader_release(w->store,(unsigned)w->reader);*w=(ni_worker){0};}}
int ni_packets(ni_worker *w,const ni_packet *p,ni_result *r,unsigned n){
 if(!w||!w->store||!p||!r||!n||n>NI_MAX_PACKETS)return 0;
 hr_query q[HR_BATCH_MAX];hr_batch_hit h[HR_BATCH_MAX];uint8_t keys[HR_BATCH_MAX][19];unsigned owner[HR_BATCH_MAX],slot[HR_BATCH_MAX],used=0;
 for(unsigned i=0;i<n;i++){r[i]=(ni_result){.status=NI_SKIP,.ref=p[i].ref};unsigned al=p[i].ip_version==4?4:p[i].ip_version==6?16:0;
  if(!al)continue;
  if(!p[i].utc_sec){r[i].status=NI_HOLD;continue;}r[i].status=NI_MISS;
  for(unsigned j=0;j<4;j++){uint16_t port=j==2?p[i].sport:p[i].dport;
   if(j>=2&&(!p[i].have_ports||p[i].fragment||(p[i].protocol!=6&&p[i].protocol!=17)||!port))continue;
   uint8_t *k=keys[used];k[0]=p[i].ip_version;memcpy(k+1,j%2?p[i].dst:p[i].src,al);unsigned len=al+1;
   if(j>=2){k[len++]=(uint8_t)(port>>8);k[len++]=(uint8_t)port;}
   q[used]=(hr_query){j<2?1u:2u,k,len,p[i].utc_sec};owner[used]=i;slot[used++]=j;r[i].count++;r[i].evaluated_mask|=1u<<j;
  }
 }
 if(!used)return 1;
 if(!hr_lookup_batch(w->store,(unsigned)w->reader,q,h,used)){for(unsigned k=0;k<used;k++)r[owner[k]].status=NI_HOLD;return 0;}
 for(unsigned k=0;k<used;k++){ni_result *v=&r[owner[k]];v->match[slot[k]]=h[k];v->generation=h[k].hits.generation;if(h[k].result<0)v->status=NI_HOLD;else if(h[k].result==1&&v->status!=NI_HOLD)v->status=NI_CANDIDATE;}
 return 1;
}
int ni_dns_key(const uint8_t *wire,size_t len,uint8_t out[253],unsigned *n){
 if(!n)return 0;
 *n=0;if(!wire||!out||len<2||len>255)return 0;size_t p=0,u=0;
 while(p<len){unsigned k=wire[p++];if(!k){if(p!=len||!u)return 0;*n=(unsigned)u;return 1;}if(k>63||k>len-p||u+(u!=0)+k>253)return 0;if(u)out[u++]='.';
  for(unsigned j=0;j<k;j++){unsigned c=wire[p++];if(c>='A'&&c<='Z')c+=32;if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||(c=='-'&&j&&j+1<k)))return 0;out[u++]=(uint8_t)c;}
 }return 0;
}
int ni_l7_batch(ni_worker *w,const ni_l7 *e,ni_l7_result *out,unsigned n){
 if(!w||!w->store||!e||!out||!n||n>HR_BATCH_MAX)return 0;
 hr_query q[HR_BATCH_MAX];hr_batch_hit h[HR_BATCH_MAX];unsigned map[HR_BATCH_MAX],used=0;
 for(unsigned i=0;i<n;i++){out[i]=(ni_l7_result){.status=NI_HOLD,.capture=e[i].capture,.event_id=e[i].event_id,.packet_list_offset=e[i].packet_list_offset,.packet_count=e[i].packet_count};if(!e[i].event_id||!e[i].packet_count||!e[i].packet_list_offset||!e[i].utc_sec||e[i].type<3||e[i].type>7)continue;map[used]=i;q[used++]=(hr_query){e[i].type,e[i].key,e[i].len,e[i].utc_sec};}
 if(!used)return 1;
 if(!hr_lookup_batch(w->store,(unsigned)w->reader,q,h,used))return 0;
 for(unsigned j=0;j<used;j++){ni_l7_result *r=&out[map[j]];r->hits=h[j].hits;r->status=h[j].result<0?NI_HOLD:h[j].result?NI_CANDIDATE:NI_MISS;}return 1;
}
static unsigned be16(const uint8_t *p){return (unsigned)p[0]*256u+p[1];}
int ni_ethernet(const uint8_t *f,size_t n,ni_packet *out){
 if(!out)return -1;
 ni_packet p={.ref=out->ref,.utc_sec=out->utc_sec};*out=p;
 if(!f||n<14)return -1;
 size_t o=14;unsigned et=be16(f+12),tags=0;
 while(et==0x8100||et==0x88a8||et==0x9100){if(++tags>4)return -1;if(n-o<4||(be16(f+o)&4095u)==4095u)return -1;et=be16(f+o+2);o+=4;}
 const uint8_t *b=f+o;size_t left=n-o,head,total;
 if(et==0x0800){if(left<20||(b[0]>>4)!=4)return -1;head=(b[0]&15u)*4u;total=be16(b+2);if(head<20||head>total||total>left)return -1;p.ip_version=4;p.protocol=b[9];memcpy(p.src,b+12,4);memcpy(p.dst,b+16,4);p.fragment=(be16(b+6)&0x3fffu)!=0;}
 else if(et==0x86dd){if(left<40||(b[0]>>4)!=6)return -1;head=40;total=40u+be16(b+4);if(total>left)return -1;p.ip_version=6;p.protocol=b[6];memcpy(p.src,b+8,16);memcpy(p.dst,b+24,16);/* Extension headers are deliberately not traversed. */p.fragment=p.protocol==44;}
 else return 0;
 size_t avail=total-head;const uint8_t *l=b+head;
 if(!p.fragment&&p.protocol==6){if(avail<20||(l[12]>>4)*4u<20||(l[12]>>4)*4u>avail)return -1;p.have_ports=1;}
 if(!p.fragment&&p.protocol==17){if(avail<8||be16(l+4)<8||be16(l+4)>avail)return -1;p.have_ports=1;}
 if(p.have_ports){p.sport=(uint16_t)be16(l);p.dport=(uint16_t)be16(l+2);}*out=p;return 1;
}
