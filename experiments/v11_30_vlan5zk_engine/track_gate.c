#include <assert.h>
#include "src/binding.h"
#include "src/ndr_service_history.h"
#define TRACKS 2u
#define NS UINT64_C(1000000000)
/* Minimal test-only container for the three exact 5zj post-join accounting
 * fields. This is not a build of the integrated engine translation unit. */
typedef struct {uint64_t full_flow_wire_bytes;bool full_flow_wire_overflow;} Analysis;
typedef struct {unsigned n_shards;Analysis results[TRACKS][4];HfxHistory history;} Engine;
static bool check(Engine *e,uint64_t admission[4]){
    uint64_t full_flow_wire[TRACKS]={0};bool full_flow_wire_ok=true;
    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<e->n_shards;sh++){
        const Analysis *a=&e->results[t][sh];
        if(a->full_flow_wire_overflow||!hl_add(&full_flow_wire[t],a->full_flow_wire_bytes))full_flow_wire_ok=false;
    }
    const bool history_complete=full_flow_wire_ok&&full_flow_wire[0]==full_flow_wire[1]&&hfx_history_complete_bytes(&e->history,admission[NB_FULL_FLOW],full_flow_wire[0]);
    return history_complete;
}
int main(void){Engine e={.n_shards=4};assert(hfx_history_init(&e.history,2));uint64_t admission[4]={3,5,7,8};PacketRecord p={.ip_version=4,.protocol=17,.have_ports=1,.wire_bytes=60,.dport=4242};p.dst[0]=198;p.dst[1]=51;p.dst[2]=100;p.dst[3]=10;for(unsigned i=0;i<8;i++)hfx_history_account(&e.history,i%2,&p,(1000+i)*NS);for(unsigned t=0;t<2;t++)for(unsigned sh=0;sh<4;sh++)e.results[t][sh].full_flow_wire_bytes=120;
 assert(check(&e,admission));e.results[0][0].full_flow_wire_bytes++;assert(!check(&e,admission));e.results[1][0].full_flow_wire_bytes++;assert(!check(&e,admission));e.results[0][0].full_flow_wire_bytes--;e.results[1][0].full_flow_wire_bytes--;assert(check(&e,admission));
 e.results[0][0].full_flow_wire_overflow=true;assert(!check(&e,admission));e.results[0][0].full_flow_wire_overflow=false;e.results[0][0].full_flow_wire_bytes=UINT64_MAX;assert(!check(&e,admission));e.results[0][0].full_flow_wire_bytes=120;assert(check(&e,admission));
 e.history.lane[0].host.bytes++;e.history.lane[0].svc.bytes++;assert(hfx_history_complete(&e.history,8));assert(!check(&e,admission));e.history.lane[0].host.bytes--;e.history.lane[0].svc.bytes--;admission[3]--;assert(!check(&e,admission));admission[3]++;assert(check(&e,admission));hfx_history_destroy(&e.history);puts("PASS exact extracted 5zj post-join loop: track disagreement, equal wrong tracks, track overflow, aggregate overflow, equal wrong history, count mismatch rejected");return 0;}
