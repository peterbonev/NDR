#define _POSIX_C_SOURCE 200809L
#include "ndr_ioc_provenance.h"
#include "ndr_ioc_wire_keys.h"
#include <openssl/evp.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#define HTTP_LIMIT 16384u
#define NH 192u
#define NS 80u
#define NT 32u
static int same(const nj_span*a,const nj_span*b){return !memcmp(a->slab,b->slab,16)&&a->offset==b->offset&&a->packet.capture==b->packet.capture&&a->packet.sequence==b->packet.sequence&&a->packet.frame_offset==b->packet.frame_offset&&a->packet.section==b->packet.section&&a->packet.interface==b->packet.interface&&a->stream_offset==b->stream_offset&&a->packet_offset==b->packet_offset&&a->length==b->length;}
typedef struct {const nk_ledger*l;nk_read_frame read;void*ctx;uint32_t next;} check_ctx;
static int read_span(check_ctx*c,const nj_object*o,const nj_span*s,nk_frame*f){
 if(c->next>=c->l->count||!same(s,&c->l->spans[c->next++])||!c->read(c->ctx,s,o->session,o->direction,f)||!f->frame||f->payload_offset>f->frame_len||f->payload_len>f->frame_len-f->payload_offset||s->packet_offset<f->payload_offset)return 0;
 size_t delta=s->packet_offset-f->payload_offset;return delta<=f->payload_len&&s->length<=f->payload_len-delta;
}
static int span_check(void*v,const nj_object*o,const nj_span*s){nk_frame f={0};return read_span(v,o,s,&f);}
static int ascii_eq(const uint8_t*p,size_t n,const char*s){if(n!=strlen(s))return 0;for(size_t i=0;i<n;i++){unsigned x=p[i];if(x>='A'&&x<='Z')x+=32;if(x!=(unsigned char)s[i])return 0;}return 1;}
static int token(unsigned c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||(c&&strchr("!#$%&'*+-.^_`|~",(int)c)!=NULL);}
static size_t eol(const uint8_t*b,size_t n,size_t p){for(size_t i=p;i<n;i++){if(b[i]=='\r')return i+1<n&&b[i+1]=='\n'?i:n;if(b[i]=='\n'||b[i]==0)return n;}return n;}
static int http_key(const uint8_t*b,size_t n,uint8_t*k,unsigned*kn){
 size_t end=eol(b,n,0),m=0,t=0,hp=0,hn=0;if(end==n)return 0;
 while(m<end&&token(b[m]))m++;
 if(!m||m>=end||b[m]!=' ')return 0;
 t=m+1;while(t<end&&b[t]!=' ')t++;
 if(t==m+1||end-t!=9||memcmp(b+t," HTTP/1.1",9))return 0;
 size_t p=end+2;while(p<n){end=eol(b,n,p);if(end==n)return 0;if(end==p){if(end+2!=n||!hn)return 0;return nj_http_url(0,b+hp,hn,b+m+1,t-m-1,k,kn);}
 size_t colon=p;while(colon<end&&token(b[colon]))colon++;
 if(colon==p||colon==end||b[colon]!=':')return 0;
 size_t a=colon+1,z=end;for(size_t i=a;i<z;i++)if((b[i]<32&&b[i]!='\t')||b[i]>126)return 0;
 while(a<z&&(b[a]==' '||b[a]=='\t'))a++;
 while(z>a&&(b[z-1]==' '||b[z-1]=='\t'))z--;
 if(ascii_eq(b+p,colon-p,"host")){if(hn||z==a)return 0;hp=a;hn=z-a;}
 /* Request framing is outside this header-only profile. Reject ambiguous or
  * nonzero content-length and all transfer encoding. */
 if(ascii_eq(b+p,colon-p,"transfer-encoding"))return 0;
 if(ascii_eq(b+p,colon-p,"content-length"))return 0;
 p=end+2;
 }return 0;
}
static int ledger_matches(const nj_object*o,const nk_ledger*l){return o&&l&&l->spans&&o->capture==l->capture&&o->event==l->event&&o->session==l->session&&o->utc_sec==l->utc_sec&&o->bytes==l->bytes&&o->direction==l->direction&&o->count==l->count;}
int nk_verify_bytes(const nj_object*o,const nk_ledger*l,nk_profile profile,nk_read_frame read,void*ctx){
 if(!read||!ledger_matches(o,l))return 0;
 check_ctx c={l,read,ctx,0};if(!nj_verify_object(o,span_check,&c))return 0;
 const nj_candidate *v=o->candidate;uint8_t http[HTTP_LIMIT],key[HR_MAX_KEY];unsigned len=0;EVP_MD_CTX*m=NULL;int ok=1;
 if(profile==NK_HTTP_CLEAR){if(v->type!=4||o->bytes>HTTP_LIMIT)return 0;}
 else if(profile==NK_OBJECT_HASH){const EVP_MD*md=v->type==5?EVP_sha256():v->type==6?EVP_sha1():v->type==7?EVP_md5():NULL;if(!md)return 0;m=EVP_MD_CTX_new();ok=m&&EVP_DigestInit_ex(m,md,NULL)==1;}
 else if(profile==NK_DNS_QUERY||profile==NK_TLS_CLIENT_HELLO){if(v->type!=3||o->bytes>(profile==NK_DNS_QUERY?271u:8192u))return 0;}
 else return 0;
 c.next=0;for(uint32_t i=0;ok&&i<o->count;i++){const nj_span*s=&o->spans[i];nk_frame f={0};ok=read_span(&c,o,s,&f);if(ok){const uint8_t*p=f.frame+s->packet_offset;if(m)ok=EVP_DigestUpdate(m,p,s->length)==1;else memcpy(http+s->stream_offset,p,s->length);}}
 if(ok&&m)ok=EVP_DigestFinal_ex(m,key,&len)==1;
 else if(ok){if(profile==NK_DNS_QUERY)ok=nl_dns_key(http,(size_t)o->bytes,key,&len);else if(profile==NK_TLS_CLIENT_HELLO)ok=nl_tls_key(http,(size_t)o->bytes,key,&len);else ok=http_key(http,(size_t)o->bytes,key,&len);}
 EVP_MD_CTX_free(m);return ok&&len==v->len&&!memcmp(key,v->key,len);
}
int nk_append_verified(int fd,const nj_object*o,const nk_ledger*l,nk_profile profile,nk_read_frame read,void*ctx,nj_binding*out){if(!out)return 0;*out=(nj_binding){0};if(!nk_verify_bytes(o,l,profile,read,ctx))return 0;check_ctx c={l,read,ctx,0};return nj_append_binding(fd,o,span_check,&c,out);}
static uint64_t le(const uint8_t*p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
static int zero(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return 0;return 1;}
static int read_exact(int fd,uint64_t off,uint8_t*p,size_t n){while(n){ssize_t k=pread(fd,p,n,(off_t)off);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;off+=(uint64_t)k;p+=k;n-=(size_t)k;}return 1;}
nk_scan_status nk_scan(int fd,nk_visit visit,void*ctx,uint64_t*verified,uint64_t*records){
 if(!verified||!records)return NK_SCAN_IO;
 *verified=0;*records=0;struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0)return NK_SCAN_IO;
 uint64_t size=(uint64_t)st.st_size,pos=0;uint8_t h[NH],s[NS],digest[32],actual[32];
 while(pos<size){if(size-pos<NH)return NK_SCAN_TORN;if(!read_exact(fd,pos,h,NH))return NK_SCAN_IO;
 uint64_t count=le(h+48,4),total=le(h+56,8),bytes=le(h+40,8),hits=le(h+80,4),type=le(h+64,4),len=le(h+68,4),cursor=0;
 if(memcmp(h,"NDRL7J02",8)||!le(h+8,8)||!le(h+16,8)||!le(h+24,8)||!le(h+32,8)||!bytes||!count||count>NJ_MAX_SPANS||le(h+52,4)>1||total!=NH+count*NS+NT||type<3||type>7||!len||len>HR_MAX_KEY||!le(h+72,8)||!hits||hits>HR_SOURCES||!zero(h+84,4)||!zero(h+184,8))return NK_SCAN_CORRUPT;
 for(unsigned i=0;i<HR_SOURCES;i++)if((i<hits)==(le(h+88+8*i,8)==0))return NK_SCAN_CORRUPT;
 if(total>size-pos)return NK_SCAN_TORN;
 EVP_MD_CTX*m=EVP_MD_CTX_new();if(!m)return NK_SCAN_IO;nk_scan_status result=NK_SCAN_OK;unsigned dlen=0;
 if(EVP_DigestInit_ex(m,EVP_sha256(),NULL)!=1||EVP_DigestUpdate(m,h,NH)!=1)result=NK_SCAN_IO;
 for(uint64_t i=0;result==NK_SCAN_OK&&i<count;i++){if(!read_exact(fd,pos+NH+i*NS,s,NS)){result=NK_SCAN_IO;break;}uint64_t n=le(s+68,4),off=le(s+64,4);
 if(zero(s,16)||!le(s+16,8)||le(s+24,8)!=le(h+8,8)||!le(s+32,8)||le(s+56,8)!=cursor||!n||n>bytes-cursor||n>UINT32_MAX-off||!zero(s+72,8)){result=NK_SCAN_CORRUPT;break;}cursor+=n;if(EVP_DigestUpdate(m,s,NS)!=1)result=NK_SCAN_IO;}
 if(result==NK_SCAN_OK){if(cursor!=bytes)result=NK_SCAN_CORRUPT;else if(EVP_DigestFinal_ex(m,digest,&dlen)!=1||dlen!=32||!read_exact(fd,pos+total-NT,actual,NT))result=NK_SCAN_IO;else if(memcmp(digest,actual,32))result=NK_SCAN_CORRUPT;}
 EVP_MD_CTX_free(m);if(result!=NK_SCAN_OK)return result;
 nj_binding binding={.offset=pos,.bytes=total};memcpy(binding.digest,digest,32);pos+=total;*verified=pos;(*records)++;if(visit&&!visit(ctx,&binding))return NK_SCAN_STOP;
 }return NK_SCAN_OK;
}
