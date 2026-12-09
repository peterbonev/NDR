#include "ndr_ioc_journal_identity.h"
#include <openssl/evp.h>
#include <string.h>
static int nonzero(const uint8_t *p,size_t n){unsigned v=0;while(n--)v|=*p++;return v!=0;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[i]=(uint8_t)(v>>(8*i));}
static int digest(const uint8_t *p,size_t n,uint8_t out[32]){unsigned len=0;return EVP_Digest(p,n,out,&len,EVP_sha256(),NULL)==1&&len==32;}
int nm_identity_measure(const hr_store *s,const uint8_t id[16],nm_identity *out){
 if(!out)return 0;
 nm_identity v={0};const uint8_t *p=NULL;size_t n=0;
 if(!id||!nonzero(id,16)||!hr_history_prefix(s,&p,&n,&v.generation)||!digest(p,n,v.sha256)){*out=(nm_identity){0};return 0;}
 memcpy(v.journal_id,id,16);v.bytes=n;*out=v;return 1;
}
int nm_identity_match(const hr_store *s,const nm_identity *want){
 nm_identity got;
 return want&&nm_identity_measure(s,want->journal_id,&got)&&got.generation==want->generation&&got.bytes==want->bytes&&!memcmp(got.sha256,want->sha256,32);
}
int nm_attest(const hr_store *s,const nm_identity *want,nk_profile profile,const nj_binding *b,uint8_t out[NM_ATTEST_BYTES]){
 if(!out)return 0;
 memset(out,0,NM_ATTEST_BYTES);
 if(!b||!b->bytes||b->offset>UINT64_MAX-b->bytes||!nonzero(b->digest,32)||profile<NK_HTTP_CLEAR||profile>NK_TLS_CLIENT_HELLO||!nm_identity_match(s,want))return 0;
 memcpy(out,"NDRIOC03",8);memcpy(out+8,want->journal_id,16);put(out+24,want->generation,8);put(out+32,want->bytes,8);memcpy(out+40,want->sha256,32);put(out+72,(uint64_t)profile,4);put(out+80,b->offset,8);put(out+88,b->bytes,8);memcpy(out+96,b->digest,32);
 if(!digest(out,128,out+128)){memset(out,0,NM_ATTEST_BYTES);return 0;}return 1;
}
int nm_attest_check(const hr_store *s,const nm_identity *want,nk_profile profile,const nj_binding *b,const uint8_t *wire,size_t n){
 uint8_t canonical[NM_ATTEST_BYTES];return wire&&n==sizeof canonical&&nm_attest(s,want,profile,b,canonical)&&!memcmp(wire,canonical,n);
}
