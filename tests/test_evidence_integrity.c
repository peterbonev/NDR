#include <openssl/sha.h>
#include <assert.h>
#include <stdio.h>
static unsigned calls;
static unsigned char *counted(const unsigned char*p,size_t n,unsigned char*d){calls++;return SHA256(p,n,d);}
#define NDR_EVIDENCE_HASH counted
#include "ndr_evidence_integrity.h"
int main(void){
    NdrEvidenceSeal s={0};char p[]="abc";
    const uint8_t expected[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    assert(ndr_evidence_prepare(NDR_FAST)&&calls==0);
    assert(!ndr_evidence_prepare((NdrEvidenceMode)9)&&calls==0);
    assert(ndr_evidence_prepare(NDR_FORENSIC)&&calls==1);
    assert(!ndr_evidence_verify(&s,NDR_FORENSIC,p,3));
    assert(ndr_evidence_seal(&s,NDR_FORENSIC,p,3)&&s.hashed&&!memcmp(s.digest,expected,32));
    assert(ndr_evidence_verify(&s,NDR_FORENSIC,p,3)&&calls==3);
    p[0]='x';assert(!ndr_evidence_verify(&s,NDR_FORENSIC,p,3)&&calls==4);
    assert(!ndr_evidence_verify(&s,NDR_FAST,p,3)&&!ndr_evidence_verify(&s,NDR_FORENSIC,p,2)&&calls==4);
    assert(ndr_evidence_seal(&s,NDR_FAST,p,3)&&!s.hashed&&ndr_evidence_verify(&s,NDR_FAST,p,3));
    p[1]='y';assert(ndr_evidence_verify(&s,NDR_FAST,p,3)&&calls==4); /* length/mode only */
    assert(!ndr_evidence_verify(&s,NDR_FORENSIC,p,3)&&!ndr_evidence_verify(&s,NDR_FAST,p,2));
    assert(!ndr_evidence_seal(&s,(NdrEvidenceMode)9,p,3)&&!ndr_evidence_verify(&s,NDR_FORENSIC,p,3));
    puts("PASS SHA-256 known vector, byte mutation, mode/length mismatch, zero fast-path hash calls");return 0;
}
