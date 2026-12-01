#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include "ndr_pcapng_stream.h"
#include <inttypes.h>
typedef struct {uint64_t cap,wire,truncated;} Totals;
static bool packet(void *ctx,const uint8_t *bytes,uint32_t cap,uint32_t wire,unsigned dlt,unsigned id,uint64_t ts,uint64_t off){
    (void)bytes;(void)dlt;(void)id;(void)ts;(void)off;
    Totals *t=ctx;t->cap+=cap;t->wire+=wire;t->truncated+=cap<wire;return true;
}
int main(int argc,char **argv){
    if(argc!=2)return 2;
    FILE *f=fopen(argv[1],"rb");if(!f)return 2;
    NdrNgState s={0};Totals t={0};bool ok=ndr_ng_iterate(f,&s,packet,&t);fclose(f);
    if(!ok)return 1;
    printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",s.packets,t.wire,t.cap,t.truncated,s.sections,s.opaque);
    return 0;
}
