"""Synthetic-only end-to-end issuance and signed binary wire tests."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import subprocess
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'tools'))
sys.path.insert(0,str(HERE/'tests'))
from test_qualification_v1113 import Bundle,put
from qualify_attack import Hold,canonical
from issue_proof_permit import issue, MAGIC

NOW=1800000000000000000

class Permit(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.base=Path(td.name);self.b=Bundle(self.base)
        self.runtime_priv=Ed25519PrivateKey.generate()
        self.bridge_priv=Ed25519PrivateKey.generate()
        self.bridge_key=self.base/'bridge_ed25519_private.raw'
        self.bridge_key.write_bytes(self.bridge_priv.private_bytes(
            serialization.Encoding.Raw,serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))
        self.runtime_pub=self.runtime_priv.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
        self.runtime_claim=self.base/'runtime_claim.json'
        self.claim={'schema':'hfx.ndr.runtime.claim.v1',
            'run_nonce_hex':'a1'*16,
            'target_slot':17,'target_generation':2,'incident_epoch':8,
            'candidate_id':self.b.candidate['candidate_id'],
            'candidate_sha256':self.b.candidate_sha,
            'capture_sha256':self.b.candidate['capture_sha256'],
            'target':self.b.target,'vector':self.b.candidate['vector']}
        self.save_claim()
    def save_claim(self):
        x={**self.claim,'signature_hex':self.runtime_priv.sign(canonical(self.claim)).hex()}
        put(self.runtime_claim,x)
    def generate(self,**kwargs):
        d=dict(bundle=self.b.root/'bundle.json',trust=self.b.trust_file,
            runtime_claim_path=self.runtime_claim,runtime_public_key_hex=self.runtime_pub,
            bridge_private_key_path=self.bridge_key,now_unix_ns=NOW)
        d.update(kwargs);return issue(**d)
    def test_python_issued_permit_cold_c_verifier_cross_language(self):
        wire=self.generate()
        p=self.base/'permit.bin';p.write_bytes(wire)
        pub=self.bridge_priv.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
        c=subprocess.run([str(HERE/'build/proof_bridge_unit'),str(p),pub],
                         capture_output=True,text=True,timeout=10)
        self.assertEqual(c.returncode,0,c.stderr)
        self.assertIn('python_to_c_wire PASS',c.stdout)

    def test_signed_wire_fields(self):
        v=self.generate();self.assertEqual(len(v),242)
        self.assertEqual(v[:8],MAGIC)
        self.assertEqual(v[8:24],bytes.fromhex(self.claim['run_nonce_hex']))
        self.assertEqual(struct.unpack_from('!IQQBBBBH',v,24),
            (17,2,8,2,4,6,1,25565))
        self.assertEqual(v[50:66],b'\x0a\x01\x01\x02'+b'\x00'*12)
        self.assertEqual(struct.unpack_from('!QQ',v,66),(NOW,NOW+60_000_000_000))
        self.assertEqual(v[82:114],bytes.fromhex(self.b.candidate_sha))
        self.assertEqual(v[146:178],bytes.fromhex(self.b.candidate['capture_sha256']))
        self.bridge_priv.public_key().verify(v[178:],v[:178])
    def test_tampering_binary_fails(self):
        v=bytearray(self.generate());v[28]^=1
        with self.assertRaises(InvalidSignature):
            self.bridge_priv.public_key().verify(bytes(v[178:]),bytes(v[:178]))
    def test_unsigned_runtime_claim_rejected(self):
        doc=json.loads(self.runtime_claim.read_text());doc['target_slot']=18
        put(self.runtime_claim,doc)
        with self.assertRaisesRegex(Hold,'RUNTIME_CLAIM_SIGNATURE_FAILED'):self.generate()
    def test_separate_runtime_key_required(self):
        with self.assertRaisesRegex(Hold,'RUNTIME_CLAIM_SIGNATURE_FAILED'):
            self.generate(runtime_public_key_hex='11'*32)
    def test_duplicate_bridge_runtime_identity_forbidden(self):
        self.bridge_key.write_bytes(self.runtime_priv.private_bytes(
            serialization.Encoding.Raw,serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))
        with self.assertRaisesRegex(Hold,'MUST_DIFFER'):self.generate()
    def test_false_capture_claim_rejected_even_when_signed(self):
        self.claim['capture_sha256']='00'*32;self.save_claim()
        with self.assertRaisesRegex(Hold,'RUNTIME_CANDIDATE_MISMATCH'):self.generate()
    def test_mismatch_target_rejected_even_when_signed(self):
        self.claim['target']['port']=25564;self.save_claim()
        with self.assertRaisesRegex(Hold,'RUNTIME_TARGET_MISMATCH'):self.generate()
    def test_outside_ttl_rejected(self):
        with self.assertRaisesRegex(Hold,'INVALID_TTL'):self.generate(ttl_seconds=301)
    def test_source_bundle_cannot_issue_after_label_tamper(self):
        self.b.labels['windows'][0]['label']='BENIGN'
        put(self.b.root/'labels.json',self.b.labels)
        with self.assertRaises(Hold):self.generate()
    def test_out_of_band_bridge_key_enforced(self):
        inner=self.b.root/'bridge_private'
        inner.write_bytes(self.bridge_key.read_bytes())
        with self.assertRaisesRegex(Hold,'OUT_OF_BAND_RUNTIME_CREDENTIAL_REQUIRED'):
            self.generate(bridge_private_key_path=inner)
    def test_reflection_kind_source_port(self):
        # Independent G04 synthetic proof, not a proof of a real attack.
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        b=Bundle(Path(t.name),'G04');r=copy.deepcopy(self.claim)
        r['candidate_id']=b.candidate['candidate_id']
        r['candidate_sha256']=b.candidate_sha
        r['capture_sha256']=b.candidate['capture_sha256']
        r['vector']='G04';r['target']=b.target
        put(self.runtime_claim,{**r,'signature_hex':self.runtime_priv.sign(canonical(r)).hex()})
        wire=self.generate(bundle=b.root/'bundle.json',trust=b.trust_file)
        self.assertEqual(wire[44],4)
        self.assertEqual(wire[47],2)
        self.assertEqual(struct.unpack_from('!H',wire,48)[0],53)
        self.bridge_priv.public_key().verify(wire[178:],wire[:178])

if __name__=='__main__':unittest.main()
