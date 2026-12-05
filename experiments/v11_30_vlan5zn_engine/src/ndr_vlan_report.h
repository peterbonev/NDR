/* Cold-path JSON report helpers. No packet-path output. */
#ifndef HFX_NDR_VLAN_REPORT_H
#define HFX_NDR_VLAN_REPORT_H
#include "ndr_vlan.h"
#include <stdio.h>
#include <inttypes.h>
static inline void hfx_vlan_report_domain(const HfxVlanDomain *d){
    printf(",\"vlan_domain\":{\"namespace_id\":%" PRIu64 ",\"tags\":[",d->namespace_id);
    for(unsigned i=0;i<d->count&&i<HFX_VLAN_MAX;i++){
        if(i)printf(",");
        printf("{\"tpid\":%u,\"vid\":%u}",(unsigned)d->tpid[i],(unsigned)d->vid[i]);
    }
    printf("],\"valid\":%s}",hfx_vlan_domain_valid(d)?"true":"false");
}
static inline void hfx_vlan_report_stack(const HfxVlanStack *s,HfxVlanStatus status){
    printf(",\"vlan_status\":%u,\"vlan_tags\":[",(unsigned)status);
    for(unsigned i=0;i<s->count&&i<HFX_VLAN_MAX;i++){
        if(i)printf(",");
        const HfxVlanTag *t=&s->tag[i];
        printf("{\"tpid\":%u,\"tci\":%u,\"vid\":%u,\"pcp\":%u,\"dei\":%u,\"auxiliary\":%s}",
            (unsigned)t->tpid,(unsigned)t->tci,(unsigned)hfx_vlan_vid(t->tci),hfx_vlan_pcp(t->tci),hfx_vlan_dei(t->tci),t->auxiliary?"true":"false");
    }
    printf("]");
}
#endif
