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
#define MAX_SLABS 16384u
/* IDs are stable slab-relative page addresses; 0 denotes absent. */
typedef struct { uint64_t refs; uint32_t next; _Alignas(64) uint64_t slot[PAGE_SLOTS]; } page;
_Static_assert(sizeof(uintptr_t)<=sizeof(uint64_t),"pointer width");
#define BOOT 64u
#define FRAME 32u
#define REC 64u
#define PREP 1u
#define COMMIT 2u
#define ABORT 3u
typedef struct node { uint64_t refs,off; unsigned bit; struct node *child[2]; } node;
typedef struct root {uint64_t generation; node *trees[HR_TYPES][HR_SOURCES]; uint32_t count[HR_TYPES]; uint32_t dirs[2][HR_SOURCES]; uint8_t sources[HR_TYPES];} root;
typedef struct { _Alignas(64) _Atomic(uintptr_t) hazard; _Atomic(unsigned) claimed; } reader_slot;
struct hr_store { int fd,ro,failed; uint8_t *arena; size_t cap,used,start; uint32_t caps[HR_TYPES]; uint64_t txid,n; _Atomic(uintptr_t) published; root *pending,*retired[HR_READERS+1]; unsigned nr; page **slabs; uint32_t page_high, page_free; reader_slot readers[HR_READERS]; };
static uint64_t get64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static void put64(uint8_t *p,uint64_t x){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(x>>(8*i));}
static uint32_t get32(const uint8_t *p){return (uint32_t)get64((const uint8_t[8]){p[0],p[1],p[2],p[3]});}
static void put32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(8*i));}
static unsigned keylen(const uint8_t *p){return p[6]|((unsigned)p[7]<<8);}
static uint64_t checksum(const uint8_t *p,size_t n){uint64_t h=UINT64_C(14695981039346656037);while(n--){h^=*p++;h*=UINT64_C(1099511628211);}return h;}
static uint64_t terminal_checksum(const uint8_t *p,size_t n,unsigned kind){return (checksum(p,n)^kind)*UINT64_C(1099511628211);}
static int keyok(unsigned t,const uint8_t *p,unsigned n){if(!p||!n||n>HR_MAX_KEY||t<1||t>7)return 0;switch(t){case 1:return (n==5&&p[0]==4)||(n==17&&p[0]==6);case 2:return ((n==7&&p[0]==4)||(n==19&&p[0]==6))&&(p[n-1]||p[n-2]);case 5:return n==32;case 6:return n==20;case 7:return n==16;case 3:if(n>253)return 0;{unsigned label=0;for(unsigned i=0;i<n;i++){unsigned c=p[i];if(c=='.'){if(!label||p[i-1]=='-')return 0;label=0;}else{if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||(c=='-'&&label))||++label>63)return 0;}}return label&&p[n-1]!='-';}case 4:if(!((n>7&&!memcmp(p,"http://",7))||(n>8&&!memcmp(p,"https://",8))))return 0;for(unsigned i=0;i<n;i++)if(p[i]<33||p[i]>126||p[i]=='#'||p[i]=='\\')return 0;return 1;default:return 0;}}
/* Refcounts are writer-private: readers only access immutable bit/off/child. */
static node *retain(node *n){if(n)n->refs++;return n;}
static void release(node *n){if(n&&!--n->refs){release(n->child[0]);release(n->child[1]);free(n);}}
static node *leaf(uint64_t off){node *n=calloc(1,sizeof *n);if(n){n->refs=1;n->off=off;}return n;}
/* Takes ownership of both child references, even on failure. */
static node *branch(unsigned bit,node *a,node *b){node *n=calloc(1,sizeof *n);if(!n){release(a);release(b);return NULL;}n->refs=1;n->bit=bit;n->child[0]=a;n->child[1]=b;return n;}
/* Slabs remain mapped to stable malloc addresses for the store lifetime.
 * Only the writer allocates/recycles pages. Readers see immutable slot bytes. */
static page *page_at(const hr_store *s,uint32_t id){return &s->slabs[(id-1)/SLAB_PAGES][(id-1)%SLAB_PAGES];}
static uint32_t page_retain(hr_store *s,uint32_t id){if(id)page_at(s,id)->refs++;return id;}
static int raw(uint64_t v){return (v&1u)!=0;}
static uint64_t raw_off(uint64_t v){return v>>1;}
static node *tree_ptr(uint64_t v){return (node*)(uintptr_t)v;}
static uint64_t entry_retain(uint64_t v){if(v&&!raw(v))retain(tree_ptr(v));return v;}
static void entry_release(uint64_t v){if(v&&!raw(v))release(tree_ptr(v));}
static void page_release(hr_store *s,uint32_t id,unsigned level){if(!id)return;page *p=page_at(s,id);if(--p->refs)return;for(unsigned i=0;i<PAGE_SLOTS;i++){if(level)page_release(s,(uint32_t)p->slot[i],level-1);else entry_release(p->slot[i]);}p->next=s->page_free;s->page_free=id;}
static uint32_t page_new(hr_store *s){uint32_t id;if(s->page_free){id=s->page_free;s->page_free=page_at(s,id)->next;}else{if(s->page_high==MAX_SLABS*SLAB_PAGES)return 0;id=s->page_high+1;unsigned slab=(id-1)/SLAB_PAGES;if(!s->slabs[slab]){s->slabs[slab]=aligned_alloc(_Alignof(page),SLAB_PAGES*sizeof(page));if(!s->slabs[slab])return 0;}s->page_high=id;}page *p=page_at(s,id);memset(p,0,sizeof *p);p->refs=1;return id;}
/* An exclusive pending page can be updated in place; a shared one is copied
 * before mutation. The publication hazard protects all reachable pages. */
static int page_exclusive(hr_store *s,uint32_t *id,unsigned level){uint32_t old=*id;if(old&&page_at(s,old)->refs==1)return 1;uint32_t fresh=page_new(s);if(!fresh)return 0;page *p=page_at(s,fresh);if(old){page *q=page_at(s,old);for(unsigned i=0;i<PAGE_SLOTS;i++)p->slot[i]=level?page_retain(s,(uint32_t)q->slot[i]):entry_retain(q->slot[i]);page_release(s,old,level);}*id=fresh;return 1;}
static unsigned selector(unsigned t,const uint8_t *k,unsigned n){unsigned end=n-(t==2?2u:0u);return ((unsigned)k[end-3]<<16)|((unsigned)k[end-2]<<8)|k[end-1];}
static uint64_t dir_get(const hr_store *s,uint32_t id,unsigned idx){for(unsigned level=2;id&&level;level--)id=(uint32_t)page_at(s,id)->slot[(idx>>(8*level))&255u];return id?page_at(s,id)->slot[idx&255u]:0;}
static uint64_t *dir_edit(hr_store *s,uint32_t *id,unsigned idx){if(!page_exclusive(s,id,2))return NULL;page *p=page_at(s,*id);for(unsigned level=2;level;level--){uint64_t *slot=&p->slot[(idx>>(8*level))&255u];uint32_t child=(uint32_t)*slot;if(!page_exclusive(s,&child,level-1))return NULL;*slot=child;p=page_at(s,child);}return &p->slot[idx&255u];}
static void root_free(hr_store *s,root *r){if(r){for(unsigned t=0;t<HR_TYPES;t++)for(unsigned j=0;j<HR_SOURCES;j++)release(r->trees[t][j]);for(unsigned t=0;t<2;t++)for(unsigned j=0;j<HR_SOURCES;j++)page_release(s,r->dirs[t][j],2);free(r);}}
static root *root_new(hr_store *s,const root *old){root *r=calloc(1,sizeof *r);if(!r)return NULL;if(old){memcpy(r->count,old->count,sizeof r->count);memcpy(r->sources,old->sources,sizeof r->sources);for(unsigned t=0;t<HR_TYPES;t++)for(unsigned j=0;j<HR_SOURCES;j++)r->trees[t][j]=retain(old->trees[t][j]);for(unsigned t=0;t<2;t++)for(unsigned j=0;j<HR_SOURCES;j++)r->dirs[t][j]=page_retain(s,old->dirs[t][j]);}return r;}
/* Injective bit encoding: 16-bit length, then exact key bytes. */
static unsigned keybit(const uint8_t *k,unsigned n,unsigned bit){if(bit<16)return (n>>(15-bit))&1u;bit-=16;return bit/8<n?(k[bit/8]>>(7-bit%8))&1u:0;}
static unsigned firstdiff(const uint8_t *a,unsigned an,const uint8_t *b,unsigned bn){if(an!=bn){unsigned x=an^bn,i=0;while(!(x&(1u<<(15-i))))i++;return i;}for(unsigned j=0;j<an;j++)if(a[j]!=b[j]){unsigned x=a[j]^b[j],i=0;while(!(x&(1u<<(7-i))))i++;return 16+8*j+i;}return UINT_MAX;}
static const node *findleaf(const node *n,const uint8_t *k,unsigned len){while(n&&!n->off)n=n->child[keybit(k,len,n->bit)];return n;}
/* Path copy. new leaf is allocated only at the insertion/replacement point. */
static node *edit(node *n,const uint8_t *k,unsigned len,unsigned diff,uint64_t off){if(!n)return leaf(off);if(diff!=UINT_MAX&&(n->off||n->bit>diff)){node *l=leaf(off);if(!l)return NULL;return keybit(k,len,diff)?branch(diff,retain(n),l):branch(diff,l,retain(n));}if(n->off)return leaf(off);unsigned side=keybit(k,len,n->bit);node *c=edit(n->child[side],k,len,diff,off);if(!c)return NULL;return side?branch(n->bit,retain(n->child[0]),c):branch(n->bit,c,retain(n->child[1]));}
static uint64_t candidate(uint64_t v,const uint8_t *k,unsigned n){if(raw(v))return raw_off(v);const node *l=findleaf(tree_ptr(v),k,n);return l?l->off:0;}
static int apply(hr_store *s,root *r,size_t off){const uint8_t *p=s->arena+off;unsigned src=get32(p)-1,t=p[5]-1,n=keylen(p);node **tree=&r->trees[t][src];unsigned idx=t<2?selector(t+1,p+REC,n):0;uint64_t v=t<2?dir_get(s,r->dirs[t][src],idx):(uint64_t)(uintptr_t)*tree;uint64_t old=candidate(v,p+REC,n);unsigned diff=0;int fresh=1;if(old){const uint8_t *q=s->arena+old;diff=firstdiff(p+REC,n,q+REC,keylen(q));if(diff==UINT_MAX){fresh=0;uint64_t a=get64(p+8),b=get64(q+8);if(a<b)return 0;if(a==b)return !memcmp(p,q,REC+n)?2:0;}}if(fresh&&r->count[t]>=s->caps[t])return 0;
 if(t<2){uint64_t *slot=dir_edit(s,&r->dirs[t][src],idx);if(!slot)return 0;uint64_t next;if(!v||(raw(v)&&!fresh)){next=((uint64_t)off<<1)|1u;}else if(raw(v)){node *l=leaf(old);if(!l)return 0;node *nn=edit(l,p+REC,n,diff,off);release(l);if(!nn)return 0;next=(uint64_t)(uintptr_t)nn;}else{node *nn=edit(tree_ptr(v),p+REC,n,diff,off);if(!nn)return 0;next=(uint64_t)(uintptr_t)nn;}entry_release(*slot);*slot=next;
 }else{node *next=edit(*tree,p+REC,n,diff,off);if(!next)return 0;release(*tree);*tree=next;}r->count[t]+=(unsigned)fresh;r->sources[t]|=(uint8_t)(1u<<src);return 1;}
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
static int replay(hr_store *s,size_t size){size_t pos=BOOT;root *cur=current(s);while(pos<size){size_t start=pos;if(size-pos<FRAME||!frameok(s->arena+pos,PREP,s->txid+1))break;uint64_t n=get64(s->arena+pos+16),payload=get64(s->arena+pos+24);if(payload>size-pos-FRAME||size-pos-FRAME-(size_t)payload<FRAME||n>payload/REC)break;pos+=FRAME;size_t end=pos+(size_t)payload;const uint8_t *f=s->arena+end;unsigned kind=f[4];if((kind!=COMMIT&&kind!=ABORT)||!frameok(f,kind,s->txid+1)||get64(f+16)!=n||get64(f+24)!=terminal_checksum(s->arena+start,FRAME+(size_t)payload,kind))break;root *next=root_new(s,cur);if(!next)return 0;int ok=1;for(uint64_t i=0;i<n;i++){if(!recok(s->arena+pos,end-pos)){ok=0;break;}if(!apply(s,next,pos)){ok=0;break;}pos+=REC+keylen(s->arena+pos);}if(!ok||pos!=end){root_free(s,next);break;}s->txid++;if(kind==COMMIT){next->generation=s->txid;atomic_store(&s->published,(uintptr_t)next);root_free(s,cur);cur=next;}else root_free(s,next);pos=end+FRAME;s->used=pos;}if(s->used!=size)s->ro=1;return 1;}
hr_store *hr_open(const char *path,int create,size_t bytes,const uint32_t caps[HR_TYPES]){if(!path||!caps||bytes<BOOT+2*FRAME||bytes>UINT64_MAX/2)return NULL;for(unsigned t=0;t<HR_TYPES;t++)if(caps[t]&&(caps[t]&(caps[t]-1)))return NULL;hr_store *s=aligned_alloc(_Alignof(hr_store),sizeof *s);if(!s)return NULL;memset(s,0,sizeof *s);s->fd=-1;s->cap=bytes;s->used=BOOT;memcpy(s->caps,caps,sizeof s->caps);atomic_init(&s->published,0);for(unsigned j=0;j<HR_READERS;j++){atomic_init(&s->readers[j].hazard,0);atomic_init(&s->readers[j].claimed,0);if(!atomic_is_lock_free(&s->readers[j].hazard)||!atomic_is_lock_free(&s->readers[j].claimed))goto fail;}if(!atomic_is_lock_free(&s->published))goto fail;s->slabs=calloc(MAX_SLABS,sizeof *s->slabs);s->arena=malloc(bytes);if(!s->arena||!s->slabs)goto fail;root *r=root_new(s,NULL);if(!r)goto fail;atomic_store(&s->published,(uintptr_t)r);s->fd=open(path,O_RDWR|O_CLOEXEC|(create?(O_CREAT|O_EXCL):0),0600);if(s->fd<0)goto fail;uint8_t b[BOOT];boot(b,caps);if(create){memcpy(s->arena,b,BOOT);if(!writeall(s->fd,b,BOOT)||fdatasync(s->fd))goto fail;}else{struct stat st;if(fstat(s->fd,&st)||st.st_size<(off_t)BOOT||(uint64_t)st.st_size>bytes||!readall(s->fd,s->arena,(size_t)st.st_size)||memcmp(b,s->arena,BOOT)||!replay(s,(size_t)st.st_size))goto fail;}return s;fail:hr_close(s);return NULL;}
void hr_close(hr_store *s){if(!s)return;if(s->fd>=0)close(s->fd);root_free(s,s->pending);root_free(s,current(s));for(unsigned i=0;i<s->nr;i++)root_free(s,s->retired[i]);if(s->slabs){for(unsigned i=0;i<MAX_SLABS;i++)free(s->slabs[i]);free(s->slabs);}free(s->arena);free(s);}
int hr_readonly(const hr_store *s){return !s||s->ro;}
int hr_lockfree(const hr_store *s){return s&&atomic_is_lock_free(&s->published);}
int hr_begin(hr_store *s){if(!s||s->ro||s->pending||s->txid==UINT64_MAX||s->cap-s->used<2*FRAME)return 0;reclaim(s);s->pending=root_new(s,current(s));if(!s->pending)return 0;s->start=s->used;s->used+=FRAME;s->n=0;s->failed=0;return 1;}
int hr_add(hr_store *s,unsigned t,const void *key,unsigned n,unsigned src,uint64_t rev,uint64_t from,uint64_t until,int active,const uint8_t digest[32]){if(!s||!s->pending||s->failed)return 0;if(!keyok(t,key,n)||!src||src>HR_SOURCES||!rev||from>=until||(active!=0&&active!=1)||!digest||s->cap-s->used<REC+n+FRAME){s->failed=1;return 0;}uint8_t *p=s->arena+s->used;put32(p,src);p[4]=(uint8_t)active;p[5]=(uint8_t)t;p[6]=(uint8_t)n;p[7]=(uint8_t)(n>>8);put64(p+8,rev);put64(p+16,from);put64(p+24,until);memcpy(p+32,digest,32);memcpy(p+REC,key,n);int a=apply(s,s->pending,s->used);if(!a){s->failed=1;return 0;}if(a==1){s->used+=REC+n;s->n++;}return 1;}
int hr_end(hr_store *s,int commit){if(!s||!s->pending)return 0;int requested=commit;commit=commit&&!s->failed;size_t payload=s->used-s->start-FRAME;frame(s->arena+s->start,PREP,s->txid+1,s->n,payload);frame(s->arena+s->used,commit?COMMIT:ABORT,s->txid+1,s->n,terminal_checksum(s->arena+s->start,FRAME+payload,commit?COMMIT:ABORT));s->used+=FRAME;if(!writeall(s->fd,s->arena+s->start,s->used-s->start)||fdatasync(s->fd)){s->ro=1;root_free(s,s->pending);s->pending=NULL;return 0;}s->txid++;if(commit){s->pending->generation=s->txid;root *old=(root*)atomic_exchange(&s->published,(uintptr_t)s->pending);s->retired[s->nr++]=old;reclaim(s);}else root_free(s,s->pending);s->pending=NULL;return !requested||commit;}
int hr_reader_acquire(hr_store *s){if(!s)return -1;for(unsigned j=0;j<HR_READERS;j++){unsigned expected=0;if(atomic_compare_exchange_strong(&s->readers[j].claimed,&expected,1))return (int)j;}return -1;}
void hr_reader_release(hr_store *s,unsigned id){if(s&&id<HR_READERS){atomic_store(&s->readers[id].hazard,0);atomic_store(&s->readers[id].claimed,0);}}
int hr_lookup_reader(hr_store *s,unsigned id,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){if(!out)return -1;*out=(hr_hits){0};if(!s||id>=HR_READERS||!atomic_load(&s->readers[id].claimed)||!keyok(t,key,n))return -1;uintptr_t v=0;unsigned tries=0;for(;tries<16;tries++){v=atomic_load(&s->published);atomic_store(&s->readers[id].hazard,v);if(v==atomic_load(&s->published))break;}if(tries==16){atomic_store(&s->readers[id].hazard,0);return -1;}const root *r=(const root*)v;out->generation=r->generation;unsigned mask=r->sources[t-1],idx=t<=2?selector(t,key,n):0;for(unsigned j=0;mask;j++,mask>>=1){if(!(mask&1u))continue;uint64_t e=t<=2?dir_get(s,r->dirs[t-1][j],idx):(uint64_t)(uintptr_t)r->trees[t-1][j];uint64_t off=candidate(e,key,n);if(off){const uint8_t *p=s->arena+off;if(keylen(p)==n&&equal_key(p+REC,key,n)&&p[4]&&get64(p+16)<=now&&now<get64(p+24))out->offsets[out->n++]=off;}}atomic_store(&s->readers[id].hazard,0);return out->n?1:0;}
int hr_lookup(hr_store *s,unsigned t,const void *key,unsigned n,uint64_t now,hr_hits *out){int id=hr_reader_acquire(s);if(id<0){if(out)*out=(hr_hits){0};return -1;}int r=hr_lookup_reader(s,(unsigned)id,t,key,n,now,out);hr_reader_release(s,(unsigned)id);return r;}
void hr_reclaim_quiescent(hr_store *s){if(s)reclaim(s);}
uint64_t hr_bytes(const hr_store *s){return s?s->used:0;}

int hr_page_stats(const hr_store *s,uint32_t *allocated,uint32_t *reusable){if(!s||!allocated||!reusable)return 0;*allocated=s->page_high;*reusable=0;for(uint32_t id=s->page_free;id;id=page_at(s,id)->next){if(id>s->page_high||++*reusable>s->page_high)return 0;}return 1;}
