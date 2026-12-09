#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#define BOOT 64u
#define FRAME 32u
#define REC 64u
#define PREP 1u
#define COMMIT 2u
#define ABORT 3u
typedef struct root {uint64_t generation; uint64_t *slots[HR_TYPES]; unsigned masks[HR_TYPES];} root;
struct hr_store { int fd,ro,failed; uint8_t *arena; size_t cap,used,start; uint32_t caps[HR_TYPES]; uint64_t txid,n; _Atomic(root*) published; root *pending,*retired[HR_GENERATIONS]; unsigned nr; };
static uint64_t get64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static void put64(uint8_t *p,uint64_t x){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(x>>(8*i));}
static uint32_t get32(const uint8_t *p){return (uint32_t)get64((const uint8_t[8]){p[0],p[1],p[2],p[3]});}
static void put32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(8*i));}
static unsigned keylen(const uint8_t *p){return p[6]|((unsigned)p[7]<<8);}
static uint64_t checksum(const uint8_t *p,size_t n){uint64_t h=UINT64_C(14695981039346656037);while(n--){h^=*p++;h*=UINT64_C(1099511628211);}return h;}
static uint64_t terminal_checksum(const uint8_t *p,size_t n,unsigned kind){return (checksum(p,n)^kind)*UINT64_C(1099511628211);}
static uint64_t hashkey(const uint8_t *p,unsigned n,unsigned src){uint64_t h=checksum(p,n)^((uint64_t)src*UINT64_C(0x9e3779b97f4a7c15));h^=h>>30;h*=UINT64_C(0xbf58476d1ce4e5b9);h^=h>>27;h*=UINT64_C(0x94d049bb133111eb);return h^(h>>31);}
static int keyok(unsigned t,const uint8_t *p,unsigned n){if(!p||!n||n>HR_MAX_KEY||t<1||t>7)return 0;switch(t){case 1:return (n==5&&p[0]==4)||(n==17&&p[0]==6);case 2:return ((n==7&&p[0]==4)||(n==19&&p[0]==6))&&(p[n-1]||p[n-2]);case 5:return n==32;case 6:return n==20;case 7:return n==16;case 3:if(n>253)return 0;{unsigned label=0;for(unsigned i=0;i<n;i++){unsigned c=p[i];if(c=='.'){if(!label||p[i-1]=='-')return 0;label=0;}else{if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||(c=='-'&&label))||++label>63)return 0;}}return label&&p[n-1]!='-';}case 4:if(!((n>7&&!memcmp(p,"http://",7))||(n>8&&!memcmp(p,"https://",8))))return 0;for(unsigned i=0;i<n;i++)if(p[i]<33||p[i]>126||p[i]=='#'||p[i]=='\\')return 0;return 1;default:return 0;}}
static void root_free(root *r){if(r){for(unsigned t=0;t<HR_TYPES;t++)free(r->slots[t]);free(r);}}
static root *root_new(const hr_store *s,const root *old){root *r=calloc(1,sizeof *r);if(!r)return NULL;if(old)memcpy(r->masks,old->masks,sizeof r->masks);for(unsigned t=0;t<HR_TYPES;t++)if(s->caps[t]){size_t bytes=(size_t)s->caps[t]*sizeof(uint64_t);r->slots[t]=calloc(s->caps[t],sizeof(uint64_t));if(!r->slots[t]){root_free(r);return NULL;}if(old)memcpy(r->slots[t],old->slots[t],bytes);}return r;}
/* Return slot index or UINT32_MAX on probe exhaustion; offset 0 is empty. */
static uint32_t slot(const hr_store *s,const root *r,unsigned t,const uint8_t *key,unsigned n,unsigned src){uint32_t c=s->caps[t-1];if(!c)return UINT32_MAX;uint32_t i=(uint32_t)hashkey(key,n,src)&(c-1);for(unsigned j=0;j<HR_PROBES&&j<c;j++,i=(i+1)&(c-1)){uint64_t off=r->slots[t-1][i];if(!off)return i;const uint8_t *p=s->arena+off;if(get32(p)==src&&keylen(p)==n&&!memcmp(p+REC,key,n))return i;}return UINT32_MAX;}
static int apply(hr_store *s,root *r,size_t off){const uint8_t *p=s->arena+off;unsigned src=get32(p),t=p[5],n=keylen(p);uint32_t i=slot(s,r,t,p+REC,n,src);if(i==UINT32_MAX)return 0;uint64_t prev=r->slots[t-1][i];if(prev){const uint8_t *q=s->arena+prev;uint64_t a=get64(p+8),b=get64(q+8);if(a<b)return 0;if(a==b)return !memcmp(p,q,REC+n)?2:0;}r->slots[t-1][i]=off;r->masks[t-1]|=1u<<(src-1);return 1;}
static int recok(const uint8_t *p,size_t left){if(left<REC)return 0;unsigned n=keylen(p),src=get32(p);return n<=left-REC&&src&&src<=HR_SOURCES&&p[4]<=1&&get64(p+8)&&get64(p+16)<get64(p+24)&&keyok(p[5],p+REC,n);}
static void frame(uint8_t *p,unsigned kind,uint64_t id,uint64_t count,uint64_t value){memset(p,0,FRAME);memcpy(p,"I40D",4);p[4]=(uint8_t)kind;put64(p+8,id);put64(p+16,count);put64(p+24,value);}
static int frameok(const uint8_t *p,unsigned kind,uint64_t id){return !memcmp(p,"I40D",4)&&p[4]==kind&&!p[5]&&!p[6]&&!p[7]&&get64(p+8)==id;}
static int writeall(int fd,const uint8_t *p,size_t n){while(n){ssize_t k=write(fd,p,n>1048576?1048576:n);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;p+=k;n-=(size_t)k;}return 1;}
static int readall(int fd,uint8_t *p,size_t n){while(n){ssize_t k=read(fd,p,n>1048576?1048576:n);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;p+=k;n-=(size_t)k;}return 1;}
static void boot(uint8_t p[BOOT],const uint32_t caps[HR_TYPES]){memset(p,0,BOOT);memcpy(p,"HFXI40D1",8);for(unsigned i=0;i<HR_TYPES;i++)put32(p+8+4*i,caps[i]);put64(p+56,checksum(p,56));}
static int replay(hr_store *s,size_t size){size_t pos=BOOT;root *cur=atomic_load(&s->published);while(pos<size){size_t start=pos;if(size-pos<FRAME||!frameok(s->arena+pos,PREP,s->txid+1))break;uint64_t n=get64(s->arena+pos+16),payload=get64(s->arena+pos+24);if(payload>size-pos-FRAME||size-pos-FRAME-(size_t)payload<FRAME||n>payload/REC)break;pos+=FRAME;size_t end=pos+(size_t)payload;const uint8_t *f=s->arena+end;unsigned kind=f[4];if((kind!=COMMIT&&kind!=ABORT)||!frameok(f,kind,s->txid+1)||get64(f+16)!=n||get64(f+24)!=terminal_checksum(s->arena+start,FRAME+(size_t)payload,kind))break;root *next=root_new(s,cur);if(!next)return 0;int ok=1;for(uint64_t i=0;i<n;i++){if(!recok(s->arena+pos,end-pos)){ok=0;break;}if(!apply(s,next,pos)){ok=0;break;}pos+=REC+keylen(s->arena+pos);}if(!ok||pos!=end){root_free(next);break;}s->txid++;if(kind==COMMIT){next->generation=s->txid;atomic_store(&s->published,next);root_free(cur);cur=next;}else root_free(next);pos=end+FRAME;s->used=pos;}if(s->used!=size)s->ro=1;return 1;}
hr_store *hr_open(const char *path,int create,size_t bytes,const uint32_t caps[HR_TYPES]){if(!path||!caps||bytes<BOOT+2*FRAME)return NULL;for(unsigned t=0;t<HR_TYPES;t++)if(caps[t]&&(caps[t]&(caps[t]-1)))return NULL;hr_store *s=calloc(1,sizeof *s);if(!s)return NULL;s->fd=-1;s->cap=bytes;s->used=BOOT;memcpy(s->caps,caps,sizeof s->caps);atomic_init(&s->published,NULL);if(!atomic_is_lock_free(&s->published))goto fail;s->arena=malloc(bytes);if(!s->arena)goto fail;root *r=root_new(s,NULL);if(!r)goto fail;atomic_store(&s->published,r);s->fd=open(path,O_RDWR|O_CLOEXEC|(create?(O_CREAT|O_EXCL):0),0600);if(s->fd<0)goto fail;uint8_t b[BOOT];boot(b,caps);if(create){memcpy(s->arena,b,BOOT);if(!writeall(s->fd,b,BOOT)||fdatasync(s->fd))goto fail;}else{struct stat st;if(fstat(s->fd,&st)||st.st_size<(off_t)BOOT||(uint64_t)st.st_size>bytes||!readall(s->fd,s->arena,(size_t)st.st_size)||memcmp(b,s->arena,BOOT)||!replay(s,(size_t)st.st_size))goto fail;}return s;fail:hr_close(s);return NULL;}
void hr_close(hr_store *s){if(!s)return;if(s->fd>=0)close(s->fd);root_free(s->pending);root_free(atomic_load(&s->published));for(unsigned i=0;i<s->nr;i++)root_free(s->retired[i]);free(s->arena);free(s);}
int hr_readonly(const hr_store *s){return !s||s->ro;}
int hr_lockfree(const hr_store *s){return s&&atomic_is_lock_free(&s->published);}
int hr_begin(hr_store *s){if(!s||s->ro||s->pending||s->nr==HR_GENERATIONS||s->txid==UINT64_MAX||s->cap-s->used<2*FRAME)return 0;s->pending=root_new(s,atomic_load(&s->published));if(!s->pending)return 0;s->start=s->used;s->used+=FRAME;s->n=0;s->failed=0;return 1;}
int hr_add(hr_store *s,unsigned t,const void *key,unsigned n,unsigned src,uint64_t rev,uint64_t from,uint64_t until,int active,const uint8_t digest[32]){if(!s||!s->pending||s->failed)return 0;if(!keyok(t,key,n)||!src||src>HR_SOURCES||!rev||from>=until||(active!=0&&active!=1)||!digest||s->cap-s->used<REC+n+FRAME){s->failed=1;return 0;}uint8_t *p=s->arena+s->used;put32(p,src);p[4]=(uint8_t)active;p[5]=(uint8_t)t;p[6]=(uint8_t)n;p[7]=(uint8_t)(n>>8);put64(p+8,rev);put64(p+16,from);put64(p+24,until);memcpy(p+32,digest,32);memcpy(p+REC,key,n);int a=apply(s,s->pending,s->used);if(!a){s->failed=1;return 0;}if(a==1){s->used+=REC+n;s->n++;}return 1;}
int hr_end(hr_store *s,int commit){if(!s||!s->pending)return 0;int requested=commit;commit=commit&&!s->failed;size_t payload=s->used-s->start-FRAME;frame(s->arena+s->start,PREP,s->txid+1,s->n,payload);frame(s->arena+s->used,commit?COMMIT:ABORT,s->txid+1,s->n,terminal_checksum(s->arena+s->start,FRAME+payload,commit?COMMIT:ABORT));s->used+=FRAME;if(!writeall(s->fd,s->arena+s->start,s->used-s->start)||fdatasync(s->fd)){s->ro=1;root_free(s->pending);s->pending=NULL;return 0;}s->txid++;if(commit){s->pending->generation=s->txid;root *old=atomic_exchange_explicit(&s->published,s->pending,memory_order_acq_rel);s->retired[s->nr++]=old;}else root_free(s->pending);s->pending=NULL;return !requested||commit;}
int hr_lookup(const hr_store *s,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){if(!out)return -1;*out=(hr_hits){0};if(!s||!keyok(t,key,n))return -1;root *r=atomic_load_explicit(&s->published,memory_order_acquire);out->generation=r->generation;if(!s->caps[t-1])return 0;for(unsigned src=1;src<=HR_SOURCES;src++){if(!(r->masks[t-1]&(1u<<(src-1))))continue;uint32_t i=slot(s,r,t,key,n,src);if(i==UINT32_MAX){out->n=0;return -1;}uint64_t off=r->slots[t-1][i];if(off){const uint8_t *p=s->arena+off;if(p[4]&&get64(p+16)<=now&&now<get64(p+24))out->offsets[out->n++]=off;}}return out->n?1:0;}
void hr_reclaim_quiescent(hr_store *s){if(s){for(unsigned i=0;i<s->nr;i++)root_free(s->retired[i]);s->nr=0;}}
uint64_t hr_bytes(const hr_store *s){return s?s->used:0;}
