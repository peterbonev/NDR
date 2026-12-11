/* Linux AF_PACKET auxiliary VLAN metadata. Never reinsert a stripped tag.
 * Require exactly one complete PACKET_AUXDATA record; absence or truncation
 * is not evidence that a frame is untagged. */
#ifndef HFX_NDR_VLAN_LINUX_H
#define HFX_NDR_VLAN_LINUX_H
#include "ndr_vlan.h"
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <string.h>
#include <sys/types.h>
typedef struct { HfxVlanAux tag; bool valid; } HfxVlanRx;
static inline HfxVlanRx hfx_vlan_cmsg(struct msghdr *msg){
    HfxVlanRx r={0};unsigned count=0;
    if(!msg||(msg->msg_flags&MSG_CTRUNC)||!msg->msg_control)return r;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(msg);c;c=CMSG_NXTHDR(msg,c)){
        /* Validate length before using data, including forged test messages. */
        size_t at=(size_t)((unsigned char *)c-(unsigned char *)msg->msg_control);
        if(at>msg->msg_controllen||msg->msg_controllen-at<sizeof *c||c->cmsg_len<CMSG_LEN(0)||c->cmsg_len>msg->msg_controllen-at)return (HfxVlanRx){0};
        if(c->cmsg_level!=SOL_PACKET||c->cmsg_type!=PACKET_AUXDATA)continue;
        if(++count!=1||c->cmsg_len<CMSG_LEN(sizeof(struct tpacket_auxdata)))return (HfxVlanRx){0};
        struct tpacket_auxdata a;memcpy(&a,CMSG_DATA(c),sizeof a);
        if(a.tp_status&TP_STATUS_VLAN_VALID){
            r.tag.present=true;r.tag.tci=a.tp_vlan_tci;
            r.tag.tpid_known=(a.tp_status&TP_STATUS_VLAN_TPID_VALID)!=0;
            if(r.tag.tpid_known)r.tag.tpid=a.tp_vlan_tpid;
        }
    }
    r.valid=count==1;return r;
}
static inline bool hfx_vlan_rx_equal(HfxVlanRx a,HfxVlanRx b){
    return a.valid&&b.valid&&a.tag.present==b.tag.present&&(!a.tag.present||
        (a.tag.tpid_known==b.tag.tpid_known&&a.tag.tpid==b.tag.tpid&&a.tag.tci==b.tag.tci));
}
/* Caller enables PACKET_AUXDATA on the socket. MSG_TRUNC still returns wire
 * length; the original returned bytes remain unmodified. */
static inline ssize_t hfx_vlan_recv(int fd,uint8_t *b,size_t n,int flags,HfxVlanRx *rx){
    union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(struct tpacket_auxdata))];} c={0};
    struct iovec iov={.iov_base=b,.iov_len=n};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=c.bytes,.msg_controllen=sizeof c.bytes};
    *rx=(HfxVlanRx){0};ssize_t k=recvmsg(fd,&msg,flags);if(k>=0)*rx=hfx_vlan_cmsg(&msg);return k;
}
#endif
