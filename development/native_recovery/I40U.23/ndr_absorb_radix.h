#ifndef NDR_ABSORB_RADIX_H
#define NDR_ABSORB_RADIX_H
#include "ndr_absorb_contract.h"
#include <stdatomic.h>
#include <stdlib.h>
#define AR_BITS 192u
typedef struct {uint8_t key[24];uint64_t id;unsigned bit;_Atomic uint32_t child[2];} ArNode;
typedef struct {ArNode *pool;uint32_t cap,used;_Atomic uint32_t root;} Ar;
static inline void ar_key(const NaKey*k,uint8_t b[24]){memcpy(b,k->run,16);for(unsigned i=0;i<8;i++)b[16+i]=(uint8_t)(k->tx>>(56-8*i));}
static inline unsigned ar_bit(const uint8_t*b,unsigned i){return (b[i/8]>>(7-i%8))&1u;}
/* Single writer, concurrent readers, no reclamation before reader quiescence. */
static inline bool ar_init(Ar*a,uint32_t cap){
    if(!a||!cap||cap==UINT32_MAX)return false;
    a->pool=calloc((size_t)cap+1,sizeof *a->pool);a->cap=cap;a->used=0;atomic_init(&a->root,0);
    if(!a->pool)return false;
    atomic_init(&a->pool[0].child[0],0);atomic_init(&a->pool[0].child[1],0);
    if(!atomic_is_lock_free(&a->root)||!atomic_is_lock_free(&a->pool[0].child[0])){free(a->pool);a->pool=NULL;return false;}return true;
}
static inline void ar_close(Ar*a){free(a->pool);a->pool=NULL;}
static inline uint32_t ar_leaf(const Ar*a,const uint8_t*b){
    uint32_t n=atomic_load_explicit(&a->root,memory_order_acquire);
    while(n&&a->pool[n].bit<AR_BITS){const ArNode*p=&a->pool[n];n=atomic_load_explicit(&p->child[ar_bit(b,p->bit)],memory_order_acquire);}return n;
}
static inline uint64_t ar_find(const Ar*a,const NaKey*k){uint8_t b[24];ar_key(k,b);uint32_t n=ar_leaf(a,b);return n&&!memcmp(a->pool[n].key,b,24)?a->pool[n].id:0;}
/* Return 1 inserted, 0 exact duplicate (same ID), -1 conflict or full. */
static inline int ar_insert(Ar*a,const NaKey*k,uint64_t id){
    if(!a||!a->pool||!k||!id||id==UINT64_MAX)return -1;
    uint8_t b[24];ar_key(k,b);uint32_t old=ar_leaf(a,b);unsigned bit=0;
    if(old){while(bit<AR_BITS&&ar_bit(b,bit)==ar_bit(a->pool[old].key,bit))bit++;
        if(bit==AR_BITS)return a->pool[old].id==id?0:-1;}
    if(a->cap-a->used<(old?2u:1u))return -1;
    _Atomic uint32_t *link=&a->root;uint32_t next=atomic_load_explicit(link,memory_order_relaxed);
    if(old){while(a->pool[next].bit<bit){ArNode*p=&a->pool[next];link=&p->child[ar_bit(b,p->bit)];next=atomic_load_explicit(link,memory_order_relaxed);}}
    uint32_t leaf=++a->used;ArNode*l=&a->pool[leaf];memcpy(l->key,b,24);l->id=id;l->bit=AR_BITS;atomic_init(&l->child[0],0);atomic_init(&l->child[1],0);
    uint32_t top=leaf;
    if(old){top=++a->used;ArNode*p=&a->pool[top];p->bit=bit;unsigned d=ar_bit(b,bit);atomic_init(&p->child[d],leaf);atomic_init(&p->child[1-d],next);}
    atomic_store_explicit(link,top,memory_order_release);return 1;
}
#endif
