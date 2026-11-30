#!/usr/bin/env python3
"""Read-only inspector for V11.15 private append-only evidence slab.

This inspects accidental corruption and transaction structure; CRC32 is NOT
cryptographic authentication and this tool never promotes any incident.
"""
import argparse
import json
from pathlib import Path
import struct
import zlib

BOOT = 64
RECORD = 256
BOOT_MAGIC = b'HFXJ15\x00\x01'
RECORD_MAGIC = b'HFXR15\x00\x01'

def inspect(path: Path) -> dict:
    with path.open('rb') as f:
        boot=f.read(BOOT)
        if len(boot)!=BOOT or boot[:8]!=BOOT_MAGIC or struct.unpack('>II',boot[8:16])!=(BOOT,RECORD):
            raise ValueError('bad or partial boot record')
        if zlib.crc32(boot[:60]) != struct.unpack('>I',boot[60:64])[0]:
            raise ValueError('boot checksum mismatch')
        seq=1
        intent=None
        prepared=0
        applied=0
        denied=0
        while True:
            record=f.read(RECORD)
            if not record: break
            if len(record)!=RECORD:raise ValueError('torn final record — HOLD')
            if record[:8]!=RECORD_MAGIC or zlib.crc32(record[:252])!=struct.unpack('>I',record[252:])[0]:
                raise ValueError('invalid record magic/checksum — HOLD')
            if struct.unpack('>Q',record[212:220])[0]!=seq:
                raise ValueError('missing/out-of-order record — HOLD')
            typ=record[8]
            digest=record[176:208]
            if typ==1:
                if intent is not None:raise ValueError('overlapping unfinished intent — HOLD')
                intent=digest
                prepared+=1
            elif typ==2:
                if intent is None or intent!=digest:
                    raise ValueError('final without matching prepared permit — HOLD')
                intent=None
                outcome=struct.unpack('>I',record[208:212])[0]
                if outcome==0:applied+=1
                else:denied+=1
            else:
                raise ValueError('unsupported event type — HOLD')
            seq+=1
    return {
        'format':'HFXJ15', 'slab_id_hex':boot[16:32].hex(),
        'durable_records':seq-1, 'prepared_intents':prepared,
        'admitted_outcomes':applied,'rejected_outcomes':denied,
        'unfinished_intent':intent is not None,
        'trust':'CRC32 structural check only; verify original signed permits separately',
        'replay_policy':'never reapply a stored permit on restart'
    }

def main():
    p=argparse.ArgumentParser()
    p.add_argument('arena',type=Path)
    args=p.parse_args()
    try:
        result=inspect(args.arena)
    except (OSError,ValueError) as e:
        print(json.dumps({'status':'HOLD','reason':str(e)},sort_keys=True))
        raise SystemExit(2)
    print(json.dumps({'status':'PASS' if not result['unfinished_intent'] else 'HOLD',**result},indent=2,sort_keys=True))
    raise SystemExit(3 if result['unfinished_intent'] else 0)

if __name__=='__main__':main()
