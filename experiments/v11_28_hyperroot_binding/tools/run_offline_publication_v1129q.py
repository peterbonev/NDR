#!/usr/bin/env python3
"""V11.29Q offline reviewed-source publication gate.

The detached reviewer/issuer uses existing claim and submit clients during replay.
This wrapper never signs or submits permits and never creates ground truth.
Use private, stable source/review/trust directories with cooperating operators.
"""
import hashlib
import ipaddress
import os
from pathlib import Path
import stat
import struct
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import capture_inventory_v1129m as inventory
from run_offline_publication_v1129l import main, need, private_file, private_directory
from qualify_attack import evaluate, read_json, safe_ref, target_normalized
from inspect_root_export import inspect

VECTOR={'G01':1,'G02':2,'G04':4}
KIND={'service':1,'reflection':2,'protocol':3}

def configure(p):
    p.add_argument('--runtime-key',type=Path,required=True,help='Separate private runtime identity; never bridge key')
    p.add_argument('--review-trust',type=Path,help='Out-of-band independent reviewer public key registry')
    p.add_argument('--bundle',type=Path,action='append',default=[],help='Externally reviewed exact replay capture; one expected permit per bundle')
    p.add_argument('--expect-no-evidence',action='store_true',help='Explicit no-evidence run; any admitted permit holds')

def source_digest(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode),'NOT_REGULAR_REVIEW_CAPTURE')
        h=hashlib.sha256()
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
        fingerprint=inventory.fingerprint(s)
        need(fingerprint==inventory.fingerprint(os.fstat(f.fileno()))==inventory.fingerprint(path.lstat()),'REVIEW_CAPTURE_CHANGED')
        return h.hexdigest(),fingerprint

def reviewed_entries(a, capture_hash):
    entries={}
    for bundle in a.bundle:
        cert=evaluate(bundle,a.review_trust)
        need(cert['status']=='PROVEN_ATTACK' and cert['live_activation'] is False,'INDEPENDENT_REVIEW_HOLD')
        need(cert['capture_sha256']==capture_hash,'REVIEW_REPLAY_CAPTURE_MISMATCH')
        doc,_=read_json(bundle)
        candidate,raw=read_json(safe_ref(bundle.resolve().parent,doc['candidate_file']))
        need(hashlib.sha256(raw).hexdigest()==cert['candidate_sha256'],'REVIEW_CANDIDATE_CHANGED')
        target=target_normalized(candidate['target'])
        ip=ipaddress.ip_address(target['ip']).packed
        if target['ip_version']==4:ip+=bytes(12)
        endpoint=struct.pack('!BBBBH',VECTOR[cert['vector']],target['ip_version'],target['protocol'],KIND[target['kind']],target['port'])+ip
        key=bytes.fromhex(cert['candidate_sha256']+cert['certificate_sha256']+capture_hash)
        need(key not in entries,'DUPLICATE_EXPECTED_CERTIFICATE')
        entries[key]=endpoint
    return entries

def prepare(a,source):
    need(source is not None and source['records']>0 and source['truncated_records']==0,'REVIEW_CAPTURE_INCOMPLETE')
    need(bool(a.bundle)!=a.expect_no_evidence,'EXPLICIT_REVIEW_OR_NO_EVIDENCE_REQUIRED')
    need(bool(a.bundle)==(a.review_trust is not None),'REVIEW_TRUST_REQUIRED_ONLY_WITH_BUNDLES')
    private_directory(a.runtime_key.parent)
    private_file(a.runtime_key)
    runtime_pin=source_digest(a.runtime_key)
    issuer_pin=source_digest(a.issuer)
    secret=a.runtime_key.read_bytes()
    issuer=a.issuer.read_bytes()
    need(hashlib.sha256(secret).hexdigest()==runtime_pin[0] and hashlib.sha256(issuer).hexdigest()==issuer_pin[0],'REVIEW_IDENTITY_CHANGED')
    need(len(secret)==len(issuer)==32,'INVALID_REVIEW_IDENTITY_SIZE')
    runtime=Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    need(runtime!=issuer,'RUNTIME_AND_BRIDGE_IDENTITY_MUST_DIFFER')
    trust_pin=None
    if a.review_trust is not None:
        private_directory(a.review_trust.parent)
        private_file(a.review_trust)
        trust_pin=source_digest(a.review_trust)
    for bundle in a.bundle:
        need(not a.runtime_key.resolve().is_relative_to(bundle.resolve().parent),'RUNTIME_KEY_MUST_BE_OUTSIDE_REVIEW_BUNDLE')
    sha,fp=source_digest(a.pcap)
    need(list(fp)==source['fingerprint'],'REVIEW_SOURCE_INVENTORY_MISMATCH')
    expected=reviewed_entries(a,sha)
    pins=(runtime_pin,issuer_pin,trust_pin)
    verify_identities(a,pins)
    return sha,fp,expected,issuer,pins

def verify_identities(a,pins):
    runtime_pin,issuer_pin,trust_pin=pins
    private_file(a.runtime_key);private_file(a.issuer)
    need(source_digest(a.runtime_key)==runtime_pin and source_digest(a.issuer)==issuer_pin,'REVIEW_IDENTITY_CHANGED')
    if a.review_trust is not None:
        private_file(a.review_trust)
        need(source_digest(a.review_trust)==trust_pin,'REVIEW_TRUST_CHANGED')

def engine_args(a):
    return ['--claim-socket',str((a.run_dir/'claim.sock').resolve()),'--runtime-key',str(a.runtime_key.resolve())]

def validate(a,review,report,root,journal,nr):
    sha,fp,expected,issuer,pins=review
    need(type(report['clock_failures']) is int and report['clock_failures']==0,'REVIEW_CLOCK_FAILURE')
    need(source_digest(a.pcap)==(sha,fp),'REVIEW_CAPTURE_CHANGED')
    verify_identities(a,pins)
    need(reviewed_entries(a,sha)==expected,'REVIEW_CERTIFICATES_CHANGED')
    export_pins=(inventory.fingerprint(private_file(root)),inventory.fingerprint(private_file(journal)))
    proof=inspect(root,issuer,journal)
    need(proof['records']==nr and proof['journal_matched'],'REVIEW_EXPORT_COUNT_MISMATCH')
    seen=set()
    with root.open('rb') as f:
        f.seek(128)
        for _ in range(nr):
            rec=f.read(512)
            need(len(rec)==512,'REVIEW_EXPORT_TORN')
            permit=rec[96:338]
            key=permit[82:178]
            need(key in expected,'UNEXPECTED_SIGNED_CERTIFICATE')
            need(permit[44:66]==expected[key],'REVIEW_PERMIT_TARGET_MISMATCH')
            need(key not in seen,'DUPLICATE_CERTIFICATE_ADMISSION')
            seen.add(key)
        need(not f.read(1),'REVIEW_EXPORT_TRAILING_BYTES')
    need(seen==set(expected),'EXPECTED_CERTIFICATE_NOT_ADMITTED')
    need(source_digest(a.pcap)==(sha,fp),'REVIEW_CAPTURE_CHANGED')
    verify_identities(a,pins)
    need(export_pins==(inventory.fingerprint(private_file(root)),inventory.fingerprint(private_file(journal))),'REVIEW_EXPORT_CHANGED')
    # No proof permits are generated or replayed by this wrapper.

if __name__=='__main__':
    raise SystemExit(main(inventory,sys.modules[__name__]))
