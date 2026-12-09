#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_l7.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/evp.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
static int ascii_alnum(unsigned c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9');}
int nj_domain(const uint8_t *s,size_t n,uint8_t out[HR_MAX_KEY],unsigned *len){
 if(!len)return 0;
 *len=0;if(!s||!out||!n||n>254)return 0;
 if(s[n-1]=='.')n--;
 if(!n||n>253)return 0;
 size_t start=0;for(size_t i=0;i<=n;i++){
  if(i==n||s[i]=='.'){if(i-start<1||i-start>63||!ascii_alnum(s[start])||!ascii_alnum(s[i-1]))return 0;start=i+1;if(i<n)out[i]='.';continue;}
  unsigned c=s[i];if(!ascii_alnum(c)&&c!='-')return 0;out[i]=(uint8_t)(c>='A'&&c<='Z'?c+32:c);
 }
 char z[254];uint8_t ip[16];memcpy(z,out,n);z[n]=0;if(inet_pton(AF_INET,z,ip)==1||inet_pton(AF_INET6,z,ip)==1)return 0;
 *len=(unsigned)n;return 1;
}
static int authority(const uint8_t *h,size_t n){
 if(!h||!n||n>260)return 0;
 size_t end=n,port=n;char addr[261];uint8_t ip[16],tmp[HR_MAX_KEY];unsigned len;
 if(h[0]=='['){size_t i=1;while(i<n&&h[i]!=']')i++;if(i==n||i<=1||i-1>=sizeof addr)return 0;memcpy(addr,h+1,i-1);addr[i-1]=0;if(memchr(addr,0,i-1)||inet_pton(AF_INET6,addr,ip)!=1)return 0;if(i+1<n){if(h[i+1]!=':')return 0;port=i+2;}}
 else {for(size_t i=0;i<n;i++)if(h[i]==':'){end=i;port=i+1;break;}if(!end)return 0;memcpy(addr,h,end);addr[end]=0;if(memchr(addr,0,end))return 0;if(inet_pton(AF_INET,addr,ip)!=1&&!nj_domain(h,end,tmp,&len))return 0;}
 if(port<n){unsigned v=0;for(size_t i=port;i<n;i++){if(h[i]<'0'||h[i]>'9'||v>6553u)return 0;v=v*10u+(unsigned)(h[i]-'0');if(v>65535)return 0;}if(!v)return 0;}
 else if(h[n-1]==':')return 0;
 return 1;
}
int nj_http_url(unsigned https,const uint8_t *host,size_t hn,const uint8_t *target,size_t tn,uint8_t out[HR_MAX_KEY],unsigned *len){
 if(!len)return 0;
 *len=0;if(!out||https>1||!authority(host,hn)||!target||!tn||target[0]!='/')return 0;
 size_t sn=https?8:7;if(tn>HR_MAX_KEY-sn-hn)return 0;
 for(size_t i=0;i<tn;i++)if(target[i]<33||target[i]>126||target[i]=='#'||target[i]=='\\')return 0;
 memcpy(out,https?"https://":"http://",sn);memcpy(out+sn,host,hn);memcpy(out+sn+hn,target,tn);*len=(unsigned)(sn+hn+tn);return 1;
}
int nj_tls_sni(const uint8_t *s,size_t n,int complete,int ech,uint8_t out[HR_MAX_KEY],unsigned *len){if(!len)return 0;
 *len=0;return complete&&!ech&&s&&n&&s[n-1]!='.'&&nj_domain(s,n,out,len);}
int nj_lookup(ni_worker *w,const nj_query *q,nj_candidate *out,unsigned count){
 if(!w||!w->store||!q||!out||!count||count>HR_BATCH_MAX)return 0;
 hr_query a[HR_BATCH_MAX];hr_batch_hit b[HR_BATCH_MAX];unsigned map[HR_BATCH_MAX],used=0;
 for(unsigned i=0;i<count;i++){
  const nj_query *v=&q[i];out[i]=(nj_candidate){.status=NI_HOLD,.capture=v->capture,.event=v->event,.session=v->session,.utc_sec=v->utc_sec,.direction=v->direction,.type=v->type};
  if(!v->capture||!v->event||!v->session||!v->utc_sec||v->direction>1||v->type<3||v->type>7||!v->key||!v->len||v->len>HR_MAX_KEY)continue;
  map[used]=i;a[used++]=(hr_query){v->type,v->key,v->len,v->utc_sec};
 }
 if(!used)return 1;
 if(!hr_lookup_batch(w->store,(unsigned)w->reader,a,b,used))return 0;
 for(unsigned j=0;j<used;j++){unsigned i=map[j];nj_candidate *v=&out[i];v->hits=b[j].hits;v->status=b[j].result<0?NI_HOLD:b[j].result?NI_CANDIDATE:NI_MISS;if(v->status==NI_CANDIDATE){v->len=q[i].len;memcpy(v->key,q[i].key,v->len);}}
 return 1;
}
static int nonzero(const uint8_t *a,size_t n){unsigned z=0;for(size_t i=0;i<n;i++)z|=a[i];return z!=0;}
int nj_verify_object(const nj_object *o,nj_resolver resolve,void *ctx){
 if(!o||!resolve||!o->capture||!o->event||!o->session||!o->utc_sec||!o->bytes||!o->count||o->count>NJ_MAX_SPANS||!o->spans)return 0;
 const nj_candidate *c=o->candidate;
 if(!c||c->status!=NI_CANDIDATE||!c->hits.generation||!c->hits.n||c->hits.n>HR_SOURCES||!c->len||c->len>HR_MAX_KEY||c->type<3||c->type>7||o->direction>1||c->direction!=o->direction||c->capture!=o->capture||c->event!=o->event||c->session!=o->session||c->utc_sec!=o->utc_sec)return 0;
 for(unsigned i=0;i<c->hits.n;i++)if(!c->hits.offsets[i])return 0;
 uint64_t cursor=0;for(uint32_t i=0;i<o->count;i++){const nj_span *s=&o->spans[i];
  if(!nonzero(s->slab,16)||!s->offset||!s->packet.sequence||s->packet.capture!=o->capture||!s->length||s->stream_offset!=cursor||s->length>o->bytes-cursor||s->length>UINT32_MAX-s->packet_offset||!resolve(ctx,o,s))return 0;
  cursor+=s->length;
 }return cursor==o->bytes;
}
/* Explicit little-endian wire ABI. 192-byte header, 80-byte span, 32-byte
 * SHA256 trailer. Digest covers header+every span. No native struct padding. */
#define NH 192u
#define NS 80u
#define NT 32u
static void le(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++){p[i]=(uint8_t)v;v>>=8;}}
static int header(const nj_object *o,uint8_t b[NH]){
 const nj_candidate *c=o->candidate;unsigned n=0;memset(b,0,NH);memcpy(b,"NDRL7J02",8);le(b+8,o->capture,8);le(b+16,o->event,8);le(b+24,o->session,8);le(b+32,o->utc_sec,8);le(b+40,o->bytes,8);le(b+48,o->count,4);le(b+52,o->direction,4);le(b+56,NH+(uint64_t)o->count*NS+NT,8);le(b+64,c->type,4);le(b+68,c->len,4);le(b+72,c->hits.generation,8);le(b+80,c->hits.n,4);for(unsigned i=0;i<c->hits.n;i++)le(b+88+8*i,c->hits.offsets[i],8);
 return EVP_Digest(c->key,c->len,b+152,&n,EVP_sha256(),NULL)==1&&n==32;
}
static void span(const nj_span *s,uint8_t b[NS]){memset(b,0,NS);memcpy(b,s->slab,16);le(b+16,s->offset,8);le(b+24,s->packet.capture,8);le(b+32,s->packet.sequence,8);le(b+40,s->packet.frame_offset,8);le(b+48,s->packet.section,4);le(b+52,s->packet.interface,4);le(b+56,s->stream_offset,8);le(b+64,s->packet_offset,4);le(b+68,s->length,4);}
static int write_all(int fd,const uint8_t *b,size_t n){while(n){ssize_t k=write(fd,b,n);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;b+=(size_t)k;n-=(size_t)k;}return 1;}
static int read_all(int fd,uint64_t pos,uint8_t *b,size_t n){if(pos>INT64_MAX||n>(uint64_t)INT64_MAX-pos)return 0;while(n){ssize_t k=pread(fd,b,n,(off_t)pos);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;b+=(size_t)k;n-=(size_t)k;pos+=(size_t)k;}return 1;}
/* No persistent file access until every reference and coverage interval passes. */
int nj_append_binding(int fd,const nj_object *o,nj_resolver resolve,void *ctx,nj_binding *out){
 if(!out)return 0;
 *out=(nj_binding){0};if(!nj_verify_object(o,resolve,ctx))return 0;
 int flags=fcntl(fd,F_GETFL);struct stat st;if(flags<0||!(flags&O_APPEND)||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0)return 0;
 uint64_t bytes=NH+(uint64_t)o->count*NS+NT,offset=(uint64_t)st.st_size;if(bytes>(uint64_t)INT64_MAX-offset)return 0;
 EVP_MD_CTX *m=EVP_MD_CTX_new();uint8_t b[NH],digest[32];unsigned len=0;int ok=m&&EVP_DigestInit_ex(m,EVP_sha256(),NULL)==1;
 if(ok){ok=header(o,b)&&EVP_DigestUpdate(m,b,NH)==1&&write_all(fd,b,NH);}
 for(uint32_t i=0;ok&&i<o->count;i++){span(&o->spans[i],b);ok=EVP_DigestUpdate(m,b,NS)==1&&write_all(fd,b,NS);}
 if(ok)ok=EVP_DigestFinal_ex(m,digest,&len)==1&&len==32&&write_all(fd,digest,32)&&fsync(fd)==0;
 EVP_MD_CTX_free(m);if(!ok)return 0;out->offset=offset;out->bytes=bytes;memcpy(out->digest,digest,32);return 1;
}
int nj_check_binding(int fd,const nj_binding *loc,const nj_object *o,nj_resolver resolve,void *ctx){
 if(!loc||!nj_verify_object(o,resolve,ctx)||loc->bytes!=NH+(uint64_t)o->count*NS+NT||loc->offset>INT64_MAX||loc->bytes>(uint64_t)INT64_MAX-loc->offset)return 0;
 EVP_MD_CTX *m=EVP_MD_CTX_new();uint8_t expected[NH],actual[NH],digest[32];unsigned len=0;uint64_t pos=loc->offset;int ok=m&&EVP_DigestInit_ex(m,EVP_sha256(),NULL)==1;
 if(ok){ok=header(o,expected)&&read_all(fd,pos,actual,NH)&&!memcmp(expected,actual,NH)&&EVP_DigestUpdate(m,actual,NH)==1;pos+=NH;}
 for(uint32_t i=0;ok&&i<o->count;i++){span(&o->spans[i],expected);ok=read_all(fd,pos,actual,NS)&&!memcmp(expected,actual,NS)&&EVP_DigestUpdate(m,actual,NS)==1;pos+=NS;}
 if(ok)ok=EVP_DigestFinal_ex(m,digest,&len)==1&&len==32&&read_all(fd,pos,actual,32)&&!memcmp(digest,actual,32)&&!memcmp(digest,loc->digest,32);
 EVP_MD_CTX_free(m);return ok;
}
