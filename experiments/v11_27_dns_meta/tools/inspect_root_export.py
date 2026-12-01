#!/usr/bin/env python3
"""Read-only, fail-closed HF-X NDR root export auditor.

This confirms the signed permit, byte-level root chain, and the matching
V11.15 durable journal, NOT the independent V11.13 reviewer ground truth.
This tool NEVER makes a live `PROVEN_ATTACK` decision or repairs a file.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

RB=b'HFXNR16\x01'
RR=b'HFXNRR1\x06'
JB=b'HFXJ15\0\1'
JR=b'HFXR15\0\1'
ROOTS={1:0x4e440101,2:0x4e440102,4:0x4e440104}

class Hold(ValueError):
    pass

def need(ok,why):
    if not ok:raise Hold(why)

def check_journal(path: Path,slab: bytes,permits: list) -> None:
    data=path.read_bytes()
    need(len(data)>=64 and data[:8]==JB,'INVALID_JOURNAL_BOOT')
    need(len(data[64:])%256==0,'TORN_JOURNAL_TAIL')
    need(zlib.crc32(data[:60])==struct.unpack_from('!I',data,60)[0],
         'INVALID_JOURNAL_BOOT_CRC')
    need(data[16:32]==slab,'UNRELATED_JOURNAL_SLAB')
    for i,rec in enumerate((data[j:j+256] for j in range(64,len(data),256)),1):
        need(rec[:8]==JR and zlib.crc32(rec[:252])==struct.unpack_from('!I',rec,252)[0],
             'INVALID_JOURNAL_RECORD')
        need(struct.unpack_from('!Q',rec,212)[0]==i,'JOURNAL_SEQ_MISMATCH')
    for journal_seq,permit,digest,utc_ns in permits:
        need(journal_seq>=2 and journal_seq<=len(data[64:])//256,'JOURNAL_RECORD_MISSING')
        off=64+(journal_seq-1)*256
        f=data[off:off+256]
        p=data[off-256:off]
        need(p[8]==1 and f[8]==2,'JOURNAL_PREPARE_FINAL_MISSING')
        need(struct.unpack_from('!I',f,208)[0]==0,'JOURNAL_NOT_ADMITTED')
        need(p[176:208]==digest and f[176:208]==digest,'PERMIT_DIGEST_MISMATCH')
        need(f[48:56]==utc_ns,'JOURNAL_ADMISSION_TIME_MISMATCH')
        need(p[12:32]==permit[24:44] and f[12:32]==permit[24:44],
             'JOURNAL_INCIDENT_MISMATCH')

def inspect(root:Path, pub:bytes,journal:Path|None=None)->dict:
    need(len(pub)==32,'BAD_PUBLIC_KEY')
    data=root.read_bytes()
    need(len(data)>=128 and data[:8]==RB,'BAD_ROOT_BOOT')
    need((len(data)-128)%512==0,'TORN_ROOT_TAIL')
    need(struct.unpack_from('!II',data,8)==(128,512),'BAD_ROOT_GEOMETRY')
    need(zlib.crc32(data[:124])==struct.unpack_from('!I',data,124)[0],
         'BAD_ROOT_BOOT_CRC')
    need(struct.unpack_from('!III',data,64)==tuple(ROOTS.values()),'BAD_ROOT_IDS')
    prev=b'\0'*32
    ordinal={v:0 for v in ROOTS}
    last_j=0
    permits=[]
    for seq,offset in enumerate(range(128,len(data),512),1):
        rec=data[offset:offset+512]
        need(rec[:8]==RR,'BAD_RECORD_MAGIC')
        need(zlib.crc32(rec[:508])==struct.unpack_from('!I',rec,508)[0],
             'BAD_RECORD_CRC')
        need(hashlib.sha256(rec[:370]).digest()==rec[370:402],
             'BAD_RECORD_SHA')
        need(rec[338:370]==prev,'CHAIN_BROKEN')
        need(struct.unpack_from('!Q',rec,16)[0]==seq,'BAD_RECORD_SEQUENCE')
        need(rec[13]==1 and rec[14:16]==b'\0\0','INVALID_ADMISSION_STATUS')
        need(rec[84:96]==b'\0'*12 and rec[402:508]==b'\0'*106,
             'NONCANONICAL_RESERVED_BYTES')
        vector=rec[12]
        need(vector in ROOTS,'UNKNOWN_VECTOR')
        ordinal[vector]+=1
        rootid=ROOTS[vector]
        need(struct.unpack_from('!I',rec,8)[0]==rootid,'WRONG_ROOT_ID')
        need(struct.unpack_from('!Q',rec,24)[0]==((rootid<<32)|ordinal[vector]),
             'WRONG_NODE_ID')
        journal_seq=struct.unpack_from('!Q',rec,32)[0]
        need(journal_seq>last_j and journal_seq>=2,'JOURNAL_SEQUENCE_REGRESSION')
        last_j=journal_seq
        permit=rec[96:338]
        need(len(permit)==242 and permit[:8]==b'HFXP14\0\1',
             'INVALID_SIGNED_PERMIT')
        need(permit[8:24]==rec[60:76]==data[48:64],
             'RUN_NONCE_MISMATCH')
        need(permit[44]==vector,'PERMIT_VECTOR_MISMATCH')
        need(struct.unpack_from('!I',permit,24)[0]==struct.unpack_from('!I',rec,56)[0],
             'TARGET_SLOT_MISMATCH')
        need(struct.unpack_from('!Q',permit,28)[0]==struct.unpack_from('!Q',rec,48)[0],
             'TARGET_GENERATION_MISMATCH')
        need(struct.unpack_from('!Q',permit,36)[0]==struct.unpack_from('!Q',rec,40)[0],
             'INCIDENT_EPOCH_MISMATCH')
        try:Ed25519PublicKey.from_public_bytes(pub).verify(permit[178:],permit[:178])
        except InvalidSignature as exc:raise Hold('INVALID_PERMIT_SIGNATURE') from exc
        digest=hashlib.sha256(permit).digest()
        permits.append((journal_seq,permit,digest,rec[76:84]))
        prev=rec[370:402]
    if journal:check_journal(journal,data[32:48],permits)
    return {'status':'PASS','format':'HFXNR16','records':sum(ordinal.values()),
        'pattern_roots':{'G01':ordinal[1],'G02':ordinal[2],'G04':ordinal[4]},
        'journal_matched':journal is not None,'chain_sha256':prev.hex(),
        'admission_status':'durable root export; reviewer ground truth must be checked separately',
        'replay_policy':'never reapply permits from root records'}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('root',type=Path)
    a.add_argument('--journal',type=Path)
    a.add_argument('--public-key-hex',required=True)
    x=a.parse_args()
    try:
        result=inspect(x.root,bytes.fromhex(x.public_key_hex),x.journal)
    except (OSError,ValueError) as exc:
        print(json.dumps({'status':'HOLD','reason':str(exc)},sort_keys=True))
        raise SystemExit(2)
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=='__main__':main()
