#include "ndr_absorb_contract.h"
#include <assert.h>
#include <stdio.h>
#define SZ (NA_HEAD+NA_REF+NA_TAIL)
typedef struct {uint8_t bytes[SZ];size_t n;bool fail;} Source;
typedef struct {Source saved;NaKey key;bool exists,uncertain;unsigned calls;NaIdentity override;} Backend;
static void put(uint8_t*p,uint64_t x){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(x>>(56-8*i));}
static bool read_bytes(void*v,uint64_t off,uint8_t*out,size_t n){Source*s=v;if(s->fail||off>s->n||n>s->n-off)return false;memcpy(out,s->bytes+off,n);return true;}
/* Single-threaded test double. Models atomic put-if-absent, not durability. */
static NaResult publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    Backend*b=v;Source x={.n=(size_t)n};b->calls++;
    if(n!=SZ||!read(src,0,x.bytes,SZ))return NA_HOLD;
    if(b->exists){if(k->tx!=b->key.tx||memcmp(k->run,b->key.run,16)||memcmp(x.bytes,b->saved.bytes,SZ))return NA_CONFLICT;
        *out=(NaIdentity){7,11};return NA_DUPLICATE;}
    b->saved=x;b->key=*k;b->exists=true;
    if(b->uncertain)return NA_UNCERTAIN;
    *out=b->override.root?b->override:(NaIdentity){7,11};return NA_CREATED;
}
static Source fixture(unsigned mode){Source s={.n=SZ};uint8_t*h=s.bytes,*r=h+NA_HEAD,*t=r+NA_REF;
    memcpy(h,"NDRPRE01",8);h[8]=1;put(h+24,2);h[32]=(uint8_t)mode;put(h+40,3);put(h+48,1);h[56]=(uint8_t)!mode;
    r[0]=4;put(r+16,128);put(r+24,5);r[32]=(uint8_t)!mode;
    memcpy(t,"NDRCOM01",8);memcpy(t+8,h+8,24);put(t+32,NA_HEAD+NA_REF);t[48]=(uint8_t)!mode;return s;}
static unsigned checks;
static void expect(Source*s,Backend*b,NaResult want){NaIdentity id={99,99};NaResult r=na_submit_verified(read_bytes,s,s->n,publish,b,&id);assert(r==want);assert((r==NA_CREATED||r==NA_DUPLICATE)?id.root==7&&id.node==11:!id.root&&!id.node);checks++;}
int main(void){for(unsigned m=0;m<2;m++){Source s=fixture(m);Backend b={0};expect(&s,&b,NA_CREATED);expect(&s,&b,NA_DUPLICATE);
    s.bytes[NA_HEAD+23]^=1;expect(&s,&b,NA_CONFLICT);s.bytes[NA_HEAD+23]^=1;
    const unsigned bad[]={0,8,31,32,33,47,55,56,88,96,119,127,128,160,168,191,199,200,208};
    for(size_t i=0;i<sizeof bad/sizeof *bad;i++){unsigned p=bad[i];unsigned before=b.calls;uint8_t old=s.bytes[p];s.bytes[p]=old?0:255;expect(&s,&b,NA_HOLD);assert(b.calls==before);s.bytes[p]=old;}
    for(size_t n=0;n<SZ;n++){s.n=n;expect(&s,&b,NA_HOLD);}s.n=SZ;
    s.fail=true;expect(&s,&b,NA_HOLD);s.fail=false;
    Backend invalid={.override={UINT32_MAX,11}};expect(&s,&invalid,NA_UNCERTAIN);Backend invalid2={.override={7,UINT64_MAX}};expect(&s,&invalid2,NA_UNCERTAIN);Backend u={.uncertain=true};expect(&s,&u,NA_UNCERTAIN);expect(&s,&u,NA_DUPLICATE);
    }printf("PASS %u assertions groups (mock backend)\n",checks);return 0;}
