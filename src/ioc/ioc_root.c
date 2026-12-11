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
#if defined(__SSE2__) && !defined(HR_SCALAR)
#include <emmintrin.h>
#endif
#define PAGE_SLOTS 256u
#define SLAB_PAGES 64u
#define MAX_SLABS 65536u
/* IDs are stable slab-relative page addresses; 0 denotes absent. */
typedef struct { uint64_t refs; uint32_t next; uint16_t count,split; } page;
_Static_assert(sizeof(page)==16,"page header");
_Static_assert(sizeof(uintptr_t)<=sizeof(uint64_t),"pointer width");
#define ROOT_LANES 9u
#define BOOT 64u
#define FRAME 32u
#define REC 64u
#define PREP 1u
#define COMMIT 2u
#define ABORT 3u
typedef struct root {uint64_t generation; uint64_t trees[ROOT_LANES][HR_SOURCES]; uint32_t count[HR_TYPES]; uint8_t sources[ROOT_LANES];} root;
typedef struct { _Alignas(64) _Atomic(uintptr_t) hazard; _Atomic(unsigned) claimed; } reader_slot;
struct hr_store { int fd,ro,failed,historical; uint8_t *arena; size_t cap,used,start; uint32_t caps[HR_TYPES]; uint64_t txid,n; _Atomic(uintptr_t) published; root *pending,*retired[HR_READERS+1]; unsigned nr; uint8_t **slabs[4]; uint32_t page_high[4], page_free[4]; reader_slot readers[HR_READERS]; };
static uint64_t get64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static void put64(uint8_t *p,uint64_t x){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(x>>(8*i));}
static uint32_t get32(const uint8_t *p){return (uint32_t)get64((const uint8_t[8]){p[0],p[1],p[2],p[3]});}
static void put32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(8*i));}
static unsigned keylen(const uint8_t *p){return p[6]|((unsigned)p[7]<<8);}
static uint64_t checksum(const uint8_t *p,size_t n){uint64_t h=UINT64_C(14695981039346656037);while(n--){h^=*p++;h*=UINT64_C(1099511628211);}return h;}
static uint64_t terminal_checksum(const uint8_t *p,size_t n,unsigned kind){return (checksum(p,n)^kind)*UINT64_C(1099511628211);}
static int keyok(unsigned t,const uint8_t *p,unsigned n){if(!p||!n||n>HR_MAX_KEY||t<1||t>7)return 0;switch(t){case 1:return (n==5&&p[0]==4)||(n==17&&p[0]==6);case 2:return ((n==7&&p[0]==4)||(n==19&&p[0]==6))&&(p[n-1]||p[n-2]);case 5:return n==32;case 6:return n==20;case 7:return n==16;case 3:if(n>253)return 0;{unsigned label=0;for(unsigned i=0;i<n;i++){unsigned c=p[i];if(c=='.'){if(!label||p[i-1]=='-')return 0;label=0;}else{if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||(c=='-'&&label))||++label>63)return 0;}}return label&&p[n-1]!='-';}case 4:if(!((n>7&&!memcmp(p,"http://",7))||(n>8&&!memcmp(p,"https://",8))))return 0;for(unsigned i=0;i<n;i++)if(p[i]<33||p[i]>126||p[i]=='#'||p[i]=='\\')return 0;return 1;default:return 0;}}
/* Four separate slab pools. IDs encode class and slab-relative position.
 * Entries are either tagged immutable journal offsets or tagged page IDs.
 * Only the single writer modifies refs/free lists; readers see immutable pages. */
static const unsigned capacity[4]={4,16,64,256};
static const unsigned meta_size[4]={16,16,32,0};
static unsigned cls(uint32_t id){return id>>30;}
static unsigned ord(uint32_t id){return (id&0x3fffffffu)-1;}
static size_t stride(unsigned c){static const size_t sizes[4]={64,160,560,2064};return sizes[c];}
static page *page_at(const hr_store *s,uint32_t id){unsigned c=cls(id),i=ord(id);return (page*)(void*)(s->slabs[c][i/SLAB_PAGES]+(i%SLAB_PAGES)*stride(c));}
static uint8_t *meta(page *p){return (uint8_t*)(p+1);}
static uint64_t *slots(page *p,unsigned c){return (uint64_t*)(void*)(meta(p)+meta_size[c]);}
static int raw(uint64_t v){return (v&1u)!=0;}
static uint64_t raw_off(uint64_t v){return v>>1;}
static uint32_t pid(uint64_t v){return (uint32_t)(v>>1);}
static uint64_t tagged(uint32_t id){return (uint64_t)id<<1;}
static uint64_t entry_retain(hr_store *s,uint64_t v){if(v&&!raw(v))page_at(s,pid(v))->refs++;return v;}
static unsigned pop64(uint64_t v){return (unsigned)__builtin_popcountll(v);}
/* Sparse labels are contiguous and SIMD-searchable; bitmap pages use rank. */
static int position(page *p,unsigned c,unsigned label){
 if(c==3)return (int)label;
 if(c==2){uint64_t *bm=(uint64_t*)(void*)meta(p);unsigned w=label/64,b=label%64;uint64_t bit=UINT64_C(1)<<b;if(!(bm[w]&bit))return -1;unsigned rank=pop64(bm[w]&(bit-1));for(unsigned i=0;i<w;i++)rank+=pop64(bm[i]);return (int)rank;}
#if defined(__SSE2__) && !defined(HR_SCALAR)
 unsigned mask=(unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128((const __m128i*)(const void*)meta(p)),_mm_set1_epi8((char)label)));mask&=(1u<<p->count)-1u;return mask?(int)__builtin_ctz(mask):-1;
#else
 for(unsigned i=0;i<p->count;i++){if(meta(p)[i]==label)return (int)i;}return -1;
#endif
}
static uint64_t page_get_ptr(page *p,unsigned c,unsigned label){if(c==3)return ((uint64_t*)(void*)(p+1))[label];int at=position(p,c,label);return at<0?0:slots(p,c)[at];}
static uint64_t page_get(const hr_store *s,uint64_t v,unsigned label){if(!v||raw(v))return 0;uint32_t id=pid(v);return page_get_ptr(page_at(s,id),cls(id),label);}
static void entry_release(hr_store *s,uint64_t v){if(!v||raw(v))return;uint32_t id=pid(v);unsigned c=cls(id);page *p=page_at(s,id);if(--p->refs)return;uint64_t *a=slots(p,c);unsigned n=c==3?256u:p->count;for(unsigned i=0;i<n;i++)entry_release(s,a[i]);p->next=s->page_free[c];s->page_free[c]=id;}
static uint64_t page_new(hr_store *s,unsigned c,unsigned split){uint32_t id;if(s->page_free[c]){id=s->page_free[c];s->page_free[c]=page_at(s,id)->next;}else{unsigned i=s->page_high[c];if(i==MAX_SLABS*SLAB_PAGES)return 0;unsigned slab=i/SLAB_PAGES;if(!s->slabs[c][slab]){s->slabs[c][slab]=malloc(SLAB_PAGES*stride(c));if(!s->slabs[c][slab])return 0;}id=(c<<30)|(i+1);s->page_high[c]++;}page *p=page_at(s,id);memset(p,0,stride(c));p->refs=1;p->split=(uint16_t)split;return tagged(id);}
/* Called only on an exclusive page with an absent label and spare capacity. */
static uint64_t *insert_slot(page *p,unsigned c,unsigned label){uint64_t *a=slots(p,c);unsigned at=p->count;if(c==3){at=label;}else if(c==2){uint64_t *bm=(uint64_t*)(void*)meta(p);unsigned w=label/64,b=label%64;uint64_t bit=UINT64_C(1)<<b;at=pop64(bm[w]&(bit-1));for(unsigned i=0;i<w;i++)at+=pop64(bm[i]);memmove(a+at+1,a+at,(p->count-at)*sizeof *a);bm[w]|=bit;}else meta(p)[at]=(uint8_t)label;p->count++;a[at]=0;return a+at;}
static int exclusive(hr_store *s,uint64_t *v,unsigned c,unsigned split){if(!*v){*v=page_new(s,c,split);return *v!=0;}uint32_t id=pid(*v);unsigned oldc=cls(id);page *p=page_at(s,id);if(oldc==c&&p->refs==1)return 1;uint64_t next=page_new(s,c,p->split);if(!next)return 0;page *q=page_at(s,pid(next));if(oldc==c){q->count=p->count;memcpy(meta(q),meta(p),meta_size[c]+capacity[c]*sizeof(uint64_t));unsigned n=c==3?256:p->count;for(unsigned i=0;i<n;i++)entry_retain(s,slots(q,c)[i]);}else if(oldc<2){for(unsigned i=0;i<p->count;i++)*insert_slot(q,c,meta(p)[i])=entry_retain(s,slots(p,oldc)[i]);}else{uint64_t *bm=(uint64_t*)(void*)meta(p);unsigned i=0;for(unsigned w=0;w<4;w++){uint64_t bits=bm[w];while(bits){unsigned b=(unsigned)__builtin_ctzll(bits);*insert_slot(q,c,64*w+b)=entry_retain(s,slots(p,oldc)[i++]);bits&=bits-1;}}}entry_release(s,*v);*v=next;return 1;}
static uint64_t *page_edit(hr_store *s,uint64_t *v,unsigned label,unsigned split){unsigned c=0;if(*v){uint32_t id=pid(*v);c=cls(id);page *p=page_at(s,id);int at=position(p,c,label);if((at<0||(c==3&&!slots(p,c)[at]))&&p->count==capacity[c]){if(c==3)return NULL;c++;}}if(!exclusive(s,v,c,split))return NULL;page *p=page_at(s,pid(*v));int at=position(p,c,label);if(at>=0&&(c!=3||slots(p,c)[at]))return slots(p,c)+at;return insert_slot(p,c,label);}
static unsigned lane(unsigned t,const uint8_t *k){return t<=2&&k[0]==6?t+6:t-1;}
static unsigned selector(unsigned t,const uint8_t *k,unsigned n){(void)t;unsigned end=n;return ((unsigned)k[end-3]<<16)|((unsigned)k[end-2]<<8)|k[end-1];}
static uint64_t dir_get(const hr_store *s,uint64_t v,unsigned idx){for(unsigned level=3;v&&level;){level--;v=page_get(s,v,(idx>>(8*level))&255u);}return v;}
static uint64_t *dir_edit(hr_store *s,uint64_t *v,unsigned idx){for(unsigned level=3;level;){level--;v=page_edit(s,v,(idx>>(8*level))&255u,0);if(!v)return NULL;}return v;}
/* Injective virtual key: length (two bytes) then canonical bytes. A secondary
 * node chooses a discriminating byte, skipping common bytes. Complete leaf
 * equality is still mandatory, including bytes skipped by the directory. */
static unsigned keybyte(const uint8_t *k,unsigned n,unsigned b){return b==0?n>>8:b==1?n&255u:b-2<n?k[b-2]:0;}
static unsigned firstdiff(const uint8_t *a,unsigned an,const uint8_t *b,unsigned bn){if(an!=bn)return (an>>8)!=(bn>>8)?0:1;for(unsigned j=0;j<an;j++)if(a[j]!=b[j])return j+2;return UINT_MAX;}
static uint64_t candidate(const hr_store *s,uint64_t v,const uint8_t *k,unsigned n){while(v&&!raw(v)){uint32_t id=pid(v);page *p=page_at(s,id);v=page_get_ptr(p,cls(id),keybyte(k,n,p->split));}return raw_off(v);}
static int tree_edit(hr_store *s,uint64_t *v,const uint8_t *k,unsigned n,uint64_t off){while(*v&&!raw(*v)){page *p=page_at(s,pid(*v));unsigned split=p->split;v=page_edit(s,v,keybyte(k,n,split),split);if(!v)return 0;}uint64_t next=(off<<1)|1u;if(!*v){*v=next;return 1;}const uint8_t *q=s->arena+raw_off(*v);unsigned qn=keylen(q),diff=firstdiff(k,n,q+REC,qn);if(diff==UINT_MAX){*v=next;return 1;}uint64_t branch=page_new(s,0,diff);if(!branch)return 0;page *p=page_at(s,pid(branch));*insert_slot(p,0,keybyte(q+REC,qn,diff))=*v;*insert_slot(p,0,keybyte(k,n,diff))=next;*v=branch;return 1;}
static void root_free(hr_store *s,root *r){if(r){for(unsigned t=0;t<ROOT_LANES;t++)for(unsigned j=0;j<HR_SOURCES;j++)entry_release(s,r->trees[t][j]);free(r);}}
static root *root_new(hr_store *s,const root *old){root *r=calloc(1,sizeof *r);if(!r)return NULL;if(old){memcpy(r->count,old->count,sizeof r->count);memcpy(r->sources,old->sources,sizeof r->sources);for(unsigned t=0;t<ROOT_LANES;t++)for(unsigned j=0;j<HR_SOURCES;j++)r->trees[t][j]=entry_retain(s,old->trees[t][j]);}return r;}
static int apply(hr_store *s,root *r,size_t off){const uint8_t *p=s->arena+off;unsigned src=get32(p)-1,t=p[5]-1,n=keylen(p);unsigned l=lane(t+1,p+REC);uint64_t *tree=&r->trees[l][src];unsigned idx=t<2?selector(t+1,p+REC,n):0;uint64_t v=t<2?dir_get(s,*tree,idx):*tree;uint64_t old=candidate(s,v,p+REC,n);int fresh=1;if(old){const uint8_t *q=s->arena+old;if(firstdiff(p+REC,n,q+REC,keylen(q))==UINT_MAX){fresh=0;uint64_t a=get64(p+8),b=get64(q+8);if(a<b)return 0;if(a==b)return !memcmp(p,q,REC+n)?2:0;}}if(fresh&&r->count[t]>=s->caps[t])return 0;if(t<2){tree=dir_edit(s,tree,idx);if(!tree)return 0;}if(!tree_edit(s,tree,p+REC,n,off))return 0;r->count[t]+=(unsigned)fresh;r->sources[l]|=(uint8_t)(1u<<src);return 1;}
static int equal_key(const uint8_t *a,const uint8_t *b,unsigned n){
#if defined(__SSE2__) && !defined(HR_SCALAR)
 if(n>=16){while(n>=16){__m128i x=_mm_loadu_si128((const __m128i *)(const void*)a),y=_mm_loadu_si128((const __m128i *)(const void*)b);if(_mm_movemask_epi8(_mm_cmpeq_epi8(x,y))!=65535)return 0;a+=16;b+=16;n-=16;}}
#endif
 return !memcmp(a,b,n);}
static root *current(const hr_store *s){return (root*)atomic_load(&s->published);}
/* Collect a single snapshot of hazard slots, then free unprotected roots.
 * SC ordering prevents a reader from both missing publication and escaping
 * the hazard scan. Readers never dereference before successful recheck. */
static void reclaim(hr_store *s){uintptr_t held[HR_READERS];for(unsigned j=0;j<HR_READERS;j++)held[j]=atomic_load(&s->readers[j].hazard);unsigned n=0;for(unsigned i=0;i<s->nr;i++){root *r=s->retired[i];int keep=0;for(unsigned j=0;j<HR_READERS;j++)if(held[j]==(uintptr_t)r){keep=1;break;}if(keep)s->retired[n++]=r;else root_free(s,r);}s->nr=n;}
static int recok(const uint8_t *p,size_t left){if(left<REC)return 0;unsigned n=keylen(p),src=get32(p);return n<=left-REC&&src&&src<=HR_SOURCES&&p[4]<=1&&get64(p+8)&&get64(p+16)<get64(p+24)&&keyok(p[5],p+REC,n);}
static void frame(uint8_t *p,unsigned kind,uint64_t id,uint64_t count,uint64_t value){memset(p,0,FRAME);memcpy(p,"I40D",4);p[4]=(uint8_t)kind;put64(p+8,id);put64(p+16,count);put64(p+24,value);}
static int frameok(const uint8_t *p,unsigned kind,uint64_t id){return !memcmp(p,"I40D",4)&&p[4]==kind&&!p[5]&&!p[6]&&!p[7]&&get64(p+8)==id;}
static int writeall(int fd,const uint8_t *p,size_t n){while(n){ssize_t k=write(fd,p,n>1048576?1048576:n);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;p+=k;n-=(size_t)k;}return 1;}
static int readall(int fd,uint8_t *p,size_t n){while(n){ssize_t k=read(fd,p,n>1048576?1048576:n);if(k<0&&errno==EINTR)continue;if(k<=0)return 0;p+=k;n-=(size_t)k;}return 1;}
static void boot(uint8_t p[BOOT],const uint32_t caps[HR_TYPES]){memset(p,0,BOOT);memcpy(p,"HFXI40D1",8);for(unsigned i=0;i<HR_TYPES;i++)put32(p+8+4*i,caps[i]);put64(p+56,checksum(p,56));}
static int replay(hr_store *s,size_t size,uint64_t stop){size_t pos=BOOT;root *cur=current(s);while(pos<size&&(!stop||s->txid<stop)){size_t start=pos;if(size-pos<FRAME||!frameok(s->arena+pos,PREP,s->txid+1))break;uint64_t n=get64(s->arena+pos+16),payload=get64(s->arena+pos+24);if(payload>size-pos-FRAME||size-pos-FRAME-(size_t)payload<FRAME||n>payload/REC)break;pos+=FRAME;size_t end=pos+(size_t)payload;const uint8_t *f=s->arena+end;unsigned kind=f[4];if((kind!=COMMIT&&kind!=ABORT)||!frameok(f,kind,s->txid+1)||get64(f+16)!=n||get64(f+24)!=terminal_checksum(s->arena+start,FRAME+(size_t)payload,kind))break;root *next=root_new(s,cur);if(!next)return 0;int ok=1;for(uint64_t i=0;i<n;i++){if(!recok(s->arena+pos,end-pos)){ok=0;break;}if(!apply(s,next,pos)){ok=0;break;}pos+=REC+keylen(s->arena+pos);}if(!ok||pos!=end){root_free(s,next);break;}s->txid++;if(kind==COMMIT){next->generation=s->txid;atomic_store(&s->published,(uintptr_t)next);root_free(s,cur);cur=next;}else root_free(s,next);pos=end+FRAME;s->used=pos;}if(s->used!=size)s->ro=1;return 1;}
static hr_store *open_internal(const char *path,int create,size_t bytes,const uint32_t caps[HR_TYPES],uint64_t history){if(!path||!caps||bytes<BOOT+2*FRAME||bytes>UINT64_MAX/2)return NULL;for(unsigned t=0;t<HR_TYPES;t++)if(caps[t]&&(caps[t]&(caps[t]-1)))return NULL;hr_store *s=aligned_alloc(_Alignof(hr_store),sizeof *s);if(!s)return NULL;memset(s,0,sizeof *s);s->fd=-1;s->cap=bytes;s->used=BOOT;memcpy(s->caps,caps,sizeof s->caps);atomic_init(&s->published,0);for(unsigned j=0;j<HR_READERS;j++){atomic_init(&s->readers[j].hazard,0);atomic_init(&s->readers[j].claimed,0);if(!atomic_is_lock_free(&s->readers[j].hazard)||!atomic_is_lock_free(&s->readers[j].claimed))goto fail;}if(!atomic_is_lock_free(&s->published))goto fail;for(unsigned c=0;c<4;c++){s->slabs[c]=calloc(MAX_SLABS,sizeof *s->slabs[c]);if(!s->slabs[c])goto fail;}s->arena=malloc(bytes);if(!s->arena)goto fail;root *r=root_new(s,NULL);if(!r)goto fail;atomic_store(&s->published,(uintptr_t)r);s->fd=open(path,(history?O_RDONLY:O_RDWR)|O_CLOEXEC|(create?(O_CREAT|O_EXCL):0),0600);if(s->fd<0)goto fail;uint8_t b[BOOT];boot(b,caps);if(create){memcpy(s->arena,b,BOOT);if(!writeall(s->fd,b,BOOT)||fdatasync(s->fd))goto fail;}else{struct stat st;if(fstat(s->fd,&st)||st.st_size<(off_t)BOOT||(uint64_t)st.st_size>bytes||!readall(s->fd,s->arena,(size_t)st.st_size)||memcmp(b,s->arena,BOOT)||!replay(s,(size_t)st.st_size,history))goto fail;}if(history){if(s->txid!=history||current(s)->generation!=history)goto fail;s->ro=1;s->historical=1;}return s;fail:hr_close(s);return NULL;}
hr_store *hr_open(const char *path,int create,size_t bytes,const uint32_t caps[HR_TYPES]){return open_internal(path,create,bytes,caps,0);}
hr_store *hr_open_history(const char *path,size_t bytes,const uint32_t caps[HR_TYPES],uint64_t generation){return generation?open_internal(path,0,bytes,caps,generation):NULL;}
void hr_close(hr_store *s){if(!s)return;if(s->fd>=0)close(s->fd);root_free(s,s->pending);root_free(s,current(s));for(unsigned i=0;i<s->nr;i++)root_free(s,s->retired[i]);for(unsigned c=0;c<4;c++)if(s->slabs[c]){for(unsigned i=0;i<MAX_SLABS;i++)free(s->slabs[c][i]);free(s->slabs[c]);}free(s->arena);free(s);}
int hr_is_history(const hr_store *s){return s&&s->historical;}
int hr_history_prefix(const hr_store *s,const uint8_t **data,size_t *size,uint64_t *generation){
 if(!data||!size||!generation)return 0;
 *data=NULL;*size=0;*generation=0;
 if(!s||!s->historical)return 0;
 *data=s->arena;*size=s->used;*generation=s->txid;return 1;
}
int hr_readonly(const hr_store *s){return !s||s->ro;}
int hr_lockfree(const hr_store *s){return s&&atomic_is_lock_free(&s->published);}
int hr_begin(hr_store *s){if(!s||s->ro||s->pending||s->txid==UINT64_MAX||s->cap-s->used<2*FRAME)return 0;reclaim(s);s->pending=root_new(s,current(s));if(!s->pending)return 0;s->start=s->used;s->used+=FRAME;s->n=0;s->failed=0;return 1;}
int hr_add(hr_store *s,unsigned t,const void *key,unsigned n,unsigned src,uint64_t rev,uint64_t from,uint64_t until,int active,const uint8_t digest[32]){if(!s||!s->pending||s->failed)return 0;if(!keyok(t,key,n)||!src||src>HR_SOURCES||!rev||from>=until||(active!=0&&active!=1)||!digest||s->cap-s->used<REC+n+FRAME){s->failed=1;return 0;}uint8_t *p=s->arena+s->used;put32(p,src);p[4]=(uint8_t)active;p[5]=(uint8_t)t;p[6]=(uint8_t)n;p[7]=(uint8_t)(n>>8);put64(p+8,rev);put64(p+16,from);put64(p+24,until);memcpy(p+32,digest,32);memcpy(p+REC,key,n);int a=apply(s,s->pending,s->used);if(!a){s->failed=1;return 0;}if(a==1){s->used+=REC+n;s->n++;}return 1;}
int hr_end(hr_store *s,int commit){if(!s||!s->pending)return 0;int requested=commit;commit=commit&&!s->failed;size_t payload=s->used-s->start-FRAME;frame(s->arena+s->start,PREP,s->txid+1,s->n,payload);frame(s->arena+s->used,commit?COMMIT:ABORT,s->txid+1,s->n,terminal_checksum(s->arena+s->start,FRAME+payload,commit?COMMIT:ABORT));s->used+=FRAME;if(!writeall(s->fd,s->arena+s->start,s->used-s->start)||fdatasync(s->fd)){s->ro=1;root_free(s,s->pending);s->pending=NULL;return 0;}s->txid++;if(commit){s->pending->generation=s->txid;root *old=(root*)atomic_exchange(&s->published,(uintptr_t)s->pending);s->retired[s->nr++]=old;reclaim(s);}else root_free(s,s->pending);s->pending=NULL;return !requested||commit;}
int hr_reader_acquire(hr_store *s){if(!s)return -1;for(unsigned j=0;j<HR_READERS;j++){unsigned expected=0;if(atomic_compare_exchange_strong(&s->readers[j].claimed,&expected,1))return (int)j;}return -1;}
void hr_reader_release(hr_store *s,unsigned id){if(s&&id<HR_READERS){atomic_store(&s->readers[id].hazard,0);atomic_store(&s->readers[id].claimed,0);}}
static const root *pin(hr_store *s,unsigned id){
 if(!s||id>=HR_READERS||!atomic_load(&s->readers[id].claimed))return NULL;
 for(unsigned tries=0;tries<16;tries++){uintptr_t v=atomic_load(&s->published);atomic_store(&s->readers[id].hazard,v);if(v==atomic_load(&s->published))return (const root*)v;}
 atomic_store(&s->readers[id].hazard,0);return NULL;
}
static void unpin(hr_store *s,unsigned id){atomic_store(&s->readers[id].hazard,0);}
static void match(const hr_store *s,uint64_t off,const void *key,unsigned n,uint64_t now,hr_hits *out){
 if(off){const uint8_t *p=s->arena+off;if(keylen(p)==n&&p[4]&&get64(p+16)<=now&&now<get64(p+24)&&equal_key(p+REC,key,n))out->offsets[out->n++]=off;}
}
static void lookup_pinned(const hr_store *s,const root *r,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){
 out->generation=r->generation;unsigned l=lane(t,key),mask=r->sources[l],idx=t<=2?selector(t,key,n):0;
 while(mask){unsigned j=(unsigned)__builtin_ctz(mask);mask&=mask-1;uint64_t e=t<=2?dir_get(s,r->trees[l][j],idx):r->trees[l][j];match(s,candidate(s,e,key,n),key,n,now,out);}
}
int hr_lookup_reader(hr_store *s,unsigned id,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){if(!out)return -1;*out=(hr_hits){0};if(!keyok(t,key,n))return -1;const root *r=pin(s,id);if(!r)return -1;lookup_pinned(s,r,t,key,n,now,out);unpin(s,id);return out->n?1:0;}
#define WAVE 8u
static void wave(const hr_store *s,const root *r,const hr_query *q,hr_batch_hit *out,unsigned count){
 unsigned lanes[WAVE]={0},indices[WAVE]={0},valid=0,sources=0;
 for(unsigned i=0;i<count;i++){if(!keyok(q[i].type,q[i].key,q[i].len))continue;valid|=1u<<i;lanes[i]=lane(q[i].type,q[i].key);sources|=r->sources[lanes[i]];if(q[i].type<=2)indices[i]=selector(q[i].type,q[i].key,q[i].len);out[i].hits.generation=r->generation;out[i].result=0;}
 while(sources){unsigned j=(unsigned)__builtin_ctz(sources);sources&=sources-1;uint64_t e[WAVE]={0};unsigned depth[WAVE]={0};unsigned pending=0;
  for(unsigned i=0;i<count;i++)if((valid&(1u<<i))&&(r->sources[lanes[i]]&(1u<<j))){e[i]=r->trees[lanes[i]][j];depth[i]=q[i].type<=2?3:0;if(e[i])pending|=1u<<i;}
  while(pending){for(unsigned bits=pending;bits;bits&=bits-1){unsigned i=(unsigned)__builtin_ctz(bits);if(raw(e[i]))__builtin_prefetch(s->arena+raw_off(e[i]),0,1);else __builtin_prefetch(page_at(s,pid(e[i])),0,1);}
   for(unsigned bits=pending;bits;bits&=bits-1){unsigned i=(unsigned)__builtin_ctz(bits);if(raw(e[i])){match(s,raw_off(e[i]),q[i].key,q[i].len,q[i].now,&out[i].hits);pending&=~(1u<<i);continue;}uint32_t id=pid(e[i]);page *p=page_at(s,id);unsigned label=depth[i]?(indices[i]>>(8*--depth[i]))&255u:keybyte(q[i].key,q[i].len,p->split);e[i]=page_get_ptr(p,cls(id),label);if(!e[i])pending&=~(1u<<i);}
  }
 }
 for(unsigned i=0;i<count;i++)if(valid&(1u<<i))out[i].result=out[i].hits.n?1:0;
}
int hr_lookup_batch(hr_store *s,unsigned id,const hr_query *q,hr_batch_hit *out,unsigned count){
 if(!q||!out||!count||count>HR_BATCH_MAX)return 0;
 for(unsigned i=0;i<count;i++)out[i]=(hr_batch_hit){.result=-1};
 const root *r=pin(s,id);if(!r)return 0;
 for(unsigned i=0;i<count;i+=WAVE){unsigned n=count-i;if(n>WAVE)n=WAVE;wave(s,r,q+i,out+i,n);}
 unpin(s,id);return 1;
}
int hr_lookup(hr_store *s,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){int id=hr_reader_acquire(s);if(id<0){if(out)*out=(hr_hits){0};return -1;}int r=hr_lookup_reader(s,(unsigned)id,t,key,n,now,out);hr_reader_release(s,(unsigned)id);return r;}
void hr_reclaim_quiescent(hr_store *s){if(s)reclaim(s);}
uint64_t hr_bytes(const hr_store *s){return s?s->used:0;}

int hr_page_stats(const hr_store *s,uint32_t *allocated,uint32_t *reusable){if(!s||!allocated||!reusable)return 0;*allocated=0;*reusable=0;for(unsigned c=0;c<4;c++){*allocated+=s->page_high[c];unsigned count=0;for(uint32_t id=s->page_free[c];id;id=page_at(s,id)->next){if(cls(id)!=c||ord(id)>=s->page_high[c]||++count>s->page_high[c])return 0;}*reusable+=count;}return 1;}
int hr_page_classes(const hr_store *s,uint32_t high[4],uint32_t unused[4],uint64_t *reserved){if(!s||!high||!unused||!reserved)return 0;*reserved=0;for(unsigned c=0;c<4;c++){high[c]=s->page_high[c];unused[c]=0;for(uint32_t id=s->page_free[c];id;id=page_at(s,id)->next){if(cls(id)!=c||ord(id)>=high[c]||++unused[c]>high[c])return 0;}*reserved+=((high[c]+SLAB_PAGES-1)/SLAB_PAGES)*SLAB_PAGES*stride(c);}return 1;}
