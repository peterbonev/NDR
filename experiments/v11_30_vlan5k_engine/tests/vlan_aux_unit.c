#define _GNU_SOURCE
#include "../src/ndr_vlan_linux.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    union {struct cmsghdr align;unsigned char bytes[2*CMSG_SPACE(sizeof(struct tpacket_auxdata))];} c={0};
    struct msghdr msg={.msg_control=c.bytes,.msg_controllen=CMSG_SPACE(sizeof(struct tpacket_auxdata))};
    struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h->cmsg_len=CMSG_LEN(sizeof(struct tpacket_auxdata));h->cmsg_level=SOL_PACKET;h->cmsg_type=PACKET_AUXDATA;
    struct tpacket_auxdata a={.tp_status=TP_STATUS_VLAN_VALID|TP_STATUS_VLAN_TPID_VALID,.tp_vlan_tci=0,.tp_vlan_tpid=0x8100};
    memcpy(CMSG_DATA(h),&a,sizeof a);HfxVlanRx rx=hfx_vlan_cmsg(&msg);assert(rx.valid&&rx.tag.present&&rx.tag.tpid_known&&rx.tag.tci==0&&rx.tag.tpid==0x8100);
    uint8_t b[34]={0},saved[34];b[12]=8;b[14]=0x45;memcpy(saved,b,sizeof b);
    HfxVlanView v=hfx_vlan_parse(b,sizeof b,1,&rx.tag);assert(v.status==HFX_VLAN_OK&&v.domain.count==1&&v.domain.vid[0]==0&&v.l3==14&&!memcmp(b,saved,sizeof b));
    HfxVlanRx old=rx;a.tp_status=TP_STATUS_VLAN_VALID;a.tp_vlan_tci=100;memcpy(CMSG_DATA(h),&a,sizeof a);rx=hfx_vlan_cmsg(&msg);assert(rx.valid&&rx.tag.present&&!rx.tag.tpid_known&&hfx_vlan_parse(b,sizeof b,1,&rx.tag).status==HFX_VLAN_AUX_UNKNOWN&&!hfx_vlan_rx_equal(old,rx));
    a.tp_status=0;memcpy(CMSG_DATA(h),&a,sizeof a);rx=hfx_vlan_cmsg(&msg);assert(rx.valid&&!rx.tag.present&&hfx_vlan_rx_equal(rx,rx));
    msg.msg_flags=MSG_CTRUNC;assert(!hfx_vlan_cmsg(&msg).valid);msg.msg_flags=0;
    h->cmsg_len=CMSG_LEN(sizeof a)-1;assert(!hfx_vlan_cmsg(&msg).valid);
    h->cmsg_len=msg.msg_controllen+1;assert(!hfx_vlan_cmsg(&msg).valid);
    h->cmsg_len=CMSG_LEN(sizeof a);msg.msg_controllen=sizeof c.bytes;struct cmsghdr *second=CMSG_NXTHDR(&msg,h);assert(second);memcpy(second,h,h->cmsg_len);assert(!hfx_vlan_cmsg(&msg).valid);
    msg.msg_controllen=CMSG_SPACE(sizeof a);h->cmsg_type=999;assert(!hfx_vlan_cmsg(&msg).valid);
    msg.msg_controllen=0;assert(!hfx_vlan_cmsg(&msg).valid);
    puts("PASS Linux AUXDATA metadata: VID0 valid, missing TPID HOLD, untagged, missing/duplicate/truncated/malformed cmsg denied, original bytes unchanged");return 0;
}
