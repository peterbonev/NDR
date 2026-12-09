#include "ndr_ioc_journal_identity.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void make(const char *p,unsigned variant){uint32_t caps[7]={128,128,128,128,128,128,128};uint8_t d[32]={(uint8_t)variant};hr_store*s=hr_open(p,1,1<<22,caps);assert(s&&hr_begin(s)&&hr_add(s,3,"example.test",12,1,1,10,20,1,d)&&hr_end(s,1));assert(hr_begin(s)&&hr_add(s,3,"example.test",12,1,2,10,20,0,d)&&hr_end(s,1));hr_close(s);}
int main(void){
 uint32_t caps[7]={128,128,128,128,128,128,128};uint8_t id[16]={1},wire[NM_ATTEST_BYTES],bad[NM_ATTEST_BYTES];make("a.bin",1);make("b.bin",2);
 hr_store*a=hr_open_history("a.bin",1<<22,caps,1),*b=hr_open_history("b.bin",1<<22,caps,1),*later=hr_open_history("a.bin",1<<22,caps,2),*live=hr_open("a.bin",0,1<<22,caps);assert(a&&b&&later&&live);
 nm_identity want,other;assert(nm_identity_measure(a,id,&want)&&nm_identity_measure(b,id,&other));assert(want.bytes==other.bytes&&want.generation==other.generation&&memcmp(want.sha256,other.sha256,32));assert(nm_identity_match(a,&want)&&!nm_identity_match(b,&want)&&!nm_identity_match(later,&want)&&!nm_identity_match(live,&want));
 hr_hits x,y;assert(hr_lookup(a,3,"example.test",12,15,&x)==1&&hr_lookup(b,3,"example.test",12,15,&y)==1&&x.generation==y.generation&&x.offsets[0]==y.offsets[0]);
 nj_binding binding={.offset=0,.bytes=384,.digest={3}};assert(nm_attest(a,&want,NK_DNS_QUERY,&binding,wire)&&nm_attest_check(a,&want,NK_DNS_QUERY,&binding,wire,sizeof wire));assert(!nm_attest_check(b,&want,NK_DNS_QUERY,&binding,wire,sizeof wire));assert(!nm_attest_check(a,&want,NK_TLS_CLIENT_HELLO,&binding,wire,sizeof wire));
 other=want;other.journal_id[0]=2;assert(!nm_attest_check(a,&other,NK_DNS_QUERY,&binding,wire,sizeof wire));nj_binding changed=binding;changed.digest[0]++;assert(!nm_attest_check(a,&want,NK_DNS_QUERY,&changed,wire,sizeof wire));
 for(size_t i=0;i<sizeof wire;i++){memcpy(bad,wire,sizeof bad);bad[i]^=1;assert(!nm_attest_check(a,&want,NK_DNS_QUERY,&binding,bad,sizeof bad));assert(!nm_attest_check(a,&want,NK_DNS_QUERY,&binding,wire,i));}
 hr_close(live);hr_close(later);hr_close(b);hr_close(a);puts("PASS historical prefix identity: distinct journal with identical offsets rejected; profile, binding, namespace, 160 mutations and 160 truncations rejected");return 0;
}
