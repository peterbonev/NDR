#ifndef NDR_EXTERNAL_INDEX_H
#define NDR_EXTERNAL_INDEX_H
/* Cold offline index, temporary host-native records, never packet payloads.
 * One coordinator; independent qsort slices; two-way external merge.
 * No mmap, DB, shared sorting locks, or persistent evidence authority. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#define XI_THREADS 16u
#ifndef XI_CREATE
#define XI_CREATE pthread_create
#endif
typedef struct {uint64_t ns,ordinal,offset;uint32_t source,section,iface,dlt,cap,wire;} XiEntry;
_Static_assert(sizeof(XiEntry)==48,"temporary index ABI");
typedef struct {XiEntry *p;size_t n;} XiSlice;
typedef struct {FILE *out;XiEntry *buf;size_t slice,used;unsigned workers,source_mask;uint64_t count,passes,read_pos;const atomic_bool *cancel;bool failed,sealed;} XiIndex;
static inline int xi_cmp(const void *av,const void *bv){const XiEntry*a=av,*b=bv;if(a->ns!=b->ns)return a->ns<b->ns?-1:1;if(a->source!=b->source)return a->source<b->source?-1:1;if(a->ordinal!=b->ordinal)return a->ordinal<b->ordinal?-1:1;return 0;}
static inline bool xi_cancelled(const XiIndex*x){return x->cancel&&atomic_load(x->cancel);}
static inline void xi_close(XiIndex*x){if(x->out)fclose(x->out);free(x->buf);*x=(XiIndex){0};}
static inline bool xi_init(XiIndex*x,size_t slice,unsigned workers,const atomic_bool*cancel){if(!x||!slice||!workers||workers>XI_THREADS||slice>SIZE_MAX/workers/sizeof(XiEntry))return false;*x=(XiIndex){.slice=slice,.workers=workers,.cancel=cancel};x->buf=malloc(slice*workers*sizeof(XiEntry));x->out=tmpfile();if(!x->buf||!x->out){xi_close(x);return false;}return true;}
static inline void *xi_sort(void*v){XiSlice*s=v;qsort(s->p,s->n,sizeof *s->p,xi_cmp);return NULL;}
static inline bool xi_flush(XiIndex*x){if(x->failed||xi_cancelled(x))return false;if(!x->used)return true;pthread_t threads[XI_THREADS];XiSlice slices[XI_THREADS];unsigned n=0;bool ok=true;for(size_t i=0;i<x->used;i+=x->slice){size_t len=x->used-i;if(len>x->slice)len=x->slice;slices[n]=(XiSlice){x->buf+i,len};if(XI_CREATE(&threads[n],NULL,xi_sort,&slices[n])){ok=false;break;}n++;}for(unsigned i=0;i<n;i++)if(pthread_join(threads[i],NULL))abort();if(!ok||xi_cancelled(x)||fwrite(x->buf,sizeof *x->buf,x->used,x->out)!=x->used){x->failed=true;return false;}x->used=0;return true;}
static inline bool xi_push(XiIndex*x,XiEntry e){if(x->sealed)return false;if(x->failed||xi_cancelled(x)||!e.ordinal||!e.wire||e.cap>e.wire||e.offset>UINT64_MAX-e.cap||x->count>=INT64_MAX/sizeof e){x->failed=true;return false;}x->buf[x->used++]=e;x->count++;return x->used<x->slice*x->workers||xi_flush(x);}
static inline bool xi_read(int fd,uint64_t i,XiEntry*e){if(i>=INT64_MAX/sizeof *e)return false;size_t n=sizeof *e;uint8_t*p=(uint8_t*)e;off_t off=(off_t)(i*sizeof *e);while(n){ssize_t k=pread(fd,p,n,off);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=(size_t)k;off+=k;}return true;}
/* Merge pairs of fixed-length runs; only two lookahead records in RAM.
 * A failed pass is never published. Caller closes the entire index on error. */
static inline bool xi_finish(XiIndex*x){if(x->sealed)return !x->failed;if(!xi_flush(x)||fflush(x->out)){x->failed=true;return false;}for(uint64_t width=x->slice;width<x->count;){FILE*next=tmpfile();if(!next){x->failed=true;return false;}bool ok=true;int fd=fileno(x->out);for(uint64_t start=0;start<x->count&&ok;){uint64_t m=start+width;if(m>x->count)m=x->count;uint64_t end=m+width;if(end>x->count)end=x->count;uint64_t a=start,b=m;XiEntry ea,eb;bool ha=false,hb=false;while(a<m||b<end){if(xi_cancelled(x)){ok=false;break;}if(!ha&&a<m){if(!xi_read(fd,a,&ea)){ok=false;break;}ha=true;}if(!hb&&b<end){if(!xi_read(fd,b,&eb)){ok=false;break;}hb=true;}bool left=ha&&(!hb||xi_cmp(&ea,&eb)<=0);if(fwrite(left?&ea:&eb,sizeof ea,1,next)!=1){ok=false;break;}if(left){ha=false;a++;}else{hb=false;b++;}}start=end;}if(!ok||fflush(next)){fclose(next);x->failed=true;return false;}fclose(x->out);x->out=next;x->passes++;if(width>x->count/2)break;width*=2;}if(xi_cancelled(x)||fseeko(x->out,0,SEEK_SET)){x->failed=true;return false;}x->sealed=true;return true;}
/* Only sealed successful output is consumable. Rank is not packet identity. */
static inline int xi_next(XiIndex*x,XiEntry*e,uint64_t*rank){if(!x||!e||!rank||!x->sealed||x->failed||xi_cancelled(x))return -1;if(x->read_pos==x->count)return 0;if(fread(e,sizeof *e,1,x->out)!=1){x->failed=true;return -1;}*rank=++x->read_pos;return 1;}
#endif
