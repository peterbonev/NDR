#!/usr/bin/env python3
"""Detached V11.14 proof admission, NEVER called by the packet hot path.

Requires V11.13 independent three-party qualification, plus a separate Ed25519
runtime-identity signature over the exact (run nonce, target, generation,
incident epoch, candidate digest, capture digest). A dedicated bridge private
key signs a short-lived binary grant. Does not publish private keys, replay
packets, or change the running detector itself.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature
from qualify_attack import evaluate, canonical, read_json, target_normalized, digest, Hold
import ipaddress

MAGIC = b'HFXP14\0\1'
WANT_SIZE = 178
KIND = {'service': 1, 'reflection': 2, 'protocol': 3}
VECTOR = {'G01': 1, 'G02': 2, 'G04': 4}

def check(cond: bool, why: str) -> None:
    if not cond:
        raise Hold(why)

def hex_field(value: object, size: int, why: str) -> bytes:
    check(isinstance(value, str) and len(value) == size * 2 and
          all(c in '0123456789abcdef' for c in value), why)
    return bytes.fromhex(value)

def u64(value: object, reason: str) -> int:
    check(type(value) is int and 0 < value < 2**64-1, reason)
    return value

def issue(bundle: Path, trust: Path, runtime_claim_path: Path,
          runtime_public_key_hex: str, bridge_private_key_path: Path,
          *, now_unix_ns: int | None = None, ttl_seconds: int = 60) -> bytes:
    check(1 <= ttl_seconds <= 300, 'INVALID_TTL')
    root = bundle.resolve().parent
    for outside in (runtime_claim_path, bridge_private_key_path):
        check(not outside.resolve().is_relative_to(root), 'OUT_OF_BAND_RUNTIME_CREDENTIAL_REQUIRED')
    cert = evaluate(bundle, trust)   # independently re-verifies entire PCAP + labels + signatures
    check(cert['status'] == 'PROVEN_ATTACK' and cert['live_activation'] is False,
          'NO_QUALIFIED_PROOF')
    claim, _ = read_json(runtime_claim_path)
    check(claim.get('schema') == 'hfx.ndr.runtime.claim.v1', 'BAD_RUNTIME_CLAIM_SCHEMA')
    check(claim.get('candidate_sha256') == cert['candidate_sha256'] and
          claim.get('capture_sha256') == cert['capture_sha256'] and
          claim.get('candidate_id') == cert['candidate_id'] and
          claim.get('vector') == cert['vector'], 'RUNTIME_CANDIDATE_MISMATCH')
    # The V11.13 certificate intentionally does not copy the target; re-read
    # the candidate file to check the exact canonical victim endpoint.
    b, _ = read_json(bundle)
    from qualify_attack import safe_ref
    candidate, _ = read_json(safe_ref(root, b['candidate_file']))
    target = target_normalized(candidate['target'])
    check(target_normalized(claim.get('target')) == target, 'RUNTIME_TARGET_MISMATCH')
    nonce = hex_field(claim.get('run_nonce_hex'), 16, 'BAD_RUNTIME_NONCE')
    u32slot = claim.get('target_slot')
    check(type(u32slot) is int and 0 <= u32slot < 16384, 'BAD_TARGET_SLOT')
    generation = u64(claim.get('target_generation'), 'BAD_GENERATION')
    episode_epoch = u64(claim.get('incident_epoch'), 'BAD_INCIDENT_EPOCH')
    pub = hex_field(runtime_public_key_hex, 32, 'BAD_RUNTIME_PUBLIC_KEY')
    sig = hex_field(claim.get('signature_hex'), 64, 'BAD_RUNTIME_SIGNATURE')
    unsigned = {k:v for k,v in claim.items() if k != 'signature_hex'}
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, canonical(unsigned))
    except InvalidSignature as exc:
        raise Hold('RUNTIME_CLAIM_SIGNATURE_FAILED') from exc
    secret = bridge_private_key_path.read_bytes()
    check(len(secret) == 32, 'INVALID_BRIDGE_PRIVATE_KEY')
    bridge = Ed25519PrivateKey.from_private_bytes(secret)
    check(bridge.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != pub,
          'RUNTIME_AND_BRIDGE_IDENTITY_MUST_DIFFER')
    now = time.time_ns() if now_unix_ns is None else now_unix_ns
    check(type(now) is int and 0 < now < 2**64-1, 'INVALID_NOW')
    expiry = now + ttl_seconds * 1_000_000_000
    check(expiry < 2**64, 'EXPIRY_OVERFLOW')
    ip = ipaddress.ip_address(target['ip']).packed
    if target['ip_version'] == 4:
        ip += b'\x00' * 12
    grant = b''.join([
        MAGIC, nonce, struct.pack('!IQQBBBBH',u32slot,generation,episode_epoch,
               VECTOR[cert['vector']],target['ip_version'],target['protocol'],
               KIND[target['kind']],target['port']),
        ip, struct.pack('!QQ',now,expiry),
        hex_field(cert['candidate_sha256'],32,'BAD_CANDIDATE_DIGEST'),
        bytes.fromhex(cert['certificate_sha256']),
        bytes.fromhex(cert['capture_sha256'])
    ])
    check(len(grant) == WANT_SIZE, 'INTERNAL_ENCODING_ERROR')
    return grant + bridge.sign(grant)

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bundle',required=True,type=Path)
    ap.add_argument('--trust',required=True,type=Path)
    ap.add_argument('--runtime-claim',required=True,type=Path)
    ap.add_argument('--runtime-public-key-hex',required=True)
    ap.add_argument('--bridge-private-key',required=True,type=Path)
    ap.add_argument('--out',required=True,type=Path)
    ap.add_argument('--ttl-seconds',type=int,default=60)
    args=ap.parse_args()
    try:
        permit=issue(args.bundle,args.trust,args.runtime_claim,
            args.runtime_public_key_hex,args.bridge_private_key,ttl_seconds=args.ttl_seconds)
        args.out.parent.mkdir(parents=True,exist_ok=True)
        fd,tmp=tempfile.mkstemp(prefix='hfx-bridge-',dir=args.out.parent)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(permit)
            os.chmod(tmp,0o600)
            os.replace(tmp,args.out)
        finally:
            if os.path.exists(tmp):os.unlink(tmp)
        print('PERMIT_SIGNED',hashlib.sha256(permit).hexdigest())
        return 0
    except (Hold,OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',str(e),file=sys.stderr)
        return 2

if __name__=='__main__':raise SystemExit(main())
