#!/usr/bin/env python3
"""HF-X NDR cold control client (no network/IP sockets, no automation).

`claim` locates an active target and obtains a runtime-signed claim; that claim
is NOT a proven attack. `submit` sends an independently signed permit into the
bounded mailbox. 'Q' means queued for cold admission; inspect journals/roots
for actual durable verdict. Never puts bridge/runtime private keys on the wire.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import os
import socket
import struct
import sys

KINDS={'service':1,'reflection':2,'protocol':3}
VECTORS={'G01':1,'G02':2,'G04':4}

def exchange(path:Path,payload:bytes)->bytes:
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as s:
        s.settimeout(4)
        s.connect(str(path))
        n=s.send(payload)
        if n!=len(payload):raise RuntimeError('PARTIAL_IPC_REQUEST')
        data=s.recv(2048)
    if not data or data==b'R':raise RuntimeError('REQUEST_REJECTED_OR_NO_ACTIVE_INCIDENT')
    return data

def locate(path:Path,target:dict,vector:str)->tuple[int,int,int,str]:
    ip=ipaddress.ip_address(target['ip'])
    version=int(target['ip_version'])
    if version!=ip.version:raise ValueError('IP_VERSION_MISMATCH')
    proto=int(target['protocol']);port=int(target['port'])
    if not(0<=proto<256 and 0<=port<=65535):raise ValueError('INVALID_ENDPOINT')
    enc=ip.packed+(b'\0'*12 if version==4 else b'')
    req=b'HFXL16\0\1'+struct.pack('!BBBBH16s2x',version,proto,
            KINDS[target['kind']],VECTORS[vector],port,enc)
    resp=exchange(path,req)
    if len(resp)!=44 or resp[:8]!=b'HFXA16\0\1':
        raise RuntimeError('INVALID_ACTIVE_INCIDENT_REPLY')
    slot,gen,epoch=struct.unpack_from('!IQQ',resp,8)
    return slot,gen,epoch,resp[28:44].hex()

def request_claim(path:Path,candidate_path:Path)->dict:
    source=candidate_path.read_bytes()
    candidate=json.loads(source)
    target=candidate['target'];vector=candidate['vector']
    candidate_id=candidate['candidate_id']
    if not (isinstance(candidate_id,str) and 1<=len(candidate_id)<=63 and
        all(ch.isascii() and (ch.isalnum() or ch in '-_.:') for ch in candidate_id)):
        raise ValueError('UNSUPPORTED_CANDIDATE_ID')
    slot,gen,epoch,nonce=locate(path,target,vector)
    req=(b'HFXC16\0\1'+struct.pack('!IQQB3x32s32s64s',
        slot,gen,epoch,VECTORS[vector],hashlib.sha256(source).digest(),
        bytes.fromhex(candidate['capture_sha256']),candidate_id.encode().ljust(64,b'\0')))
    resp=exchange(path,req)
    if not resp.startswith(b'{') or len(resp)>1024:
        raise RuntimeError('INVALID_SIGNED_CLAIM_REPLY')
    claim=json.loads(resp)
    if (claim['candidate_sha256']!=hashlib.sha256(source).hexdigest() or
        claim['capture_sha256']!=candidate['capture_sha256'] or
        claim['run_nonce_hex']!=nonce or claim['target_slot']!=slot or
        claim['target_generation']!=gen or claim['incident_epoch']!=epoch):
        raise RuntimeError('CLAIM_BINDING_MISMATCH')
    return claim

def save_exclusive(path:Path,content:bytes)->None:
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(content);f.flush();os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise

def submit(path:Path,permit:Path)->str:
    content=permit.read_bytes()
    if len(content)!=242 or content[:8]!=b'HFXP14\0\1':
        raise ValueError('INVALID_BINARY_PERMIT')
    answer=exchange(path,content)
    if answer==b'Q':return 'MAILBOX_SUBMITTED_NOT_ADMITTED'
    if answer==b'B':return 'MAILBOX_SATURATED'
    raise RuntimeError('UNKNOWN_CONTROL_RESPONSE')

def main()->int:
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest='operation',required=True)
    c=sub.add_parser('claim',help='obtain a runtime-signed incident claim')
    c.add_argument('--socket',required=True,type=Path)
    c.add_argument('--candidate',required=True,type=Path)
    c.add_argument('--out',required=True,type=Path)
    p=sub.add_parser('submit',help='submit a fully qualified signed permit')
    p.add_argument('--socket',required=True,type=Path)
    p.add_argument('--permit',required=True,type=Path)
    args=ap.parse_args()
    try:
        if args.operation=='claim':
            claim=request_claim(args.socket,args.candidate)
            save_exclusive(args.out,(json.dumps(claim,sort_keys=True,indent=2)+'\n').encode())
            print('RUNTIME_CLAIM_SIGNED_NOT_PROVEN',args.out)
        else:
            print(submit(args.socket,args.permit))
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
        print('HOLD',str(exc),file=sys.stderr)
        return 2
if __name__=='__main__':raise SystemExit(main())
