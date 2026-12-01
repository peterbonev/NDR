"""V11.16 cross-language Ed25519 runtime-claim qualification (synthetic only)."""
import json
from pathlib import Path
import subprocess
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
import sys
HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'tools'))
from qualify_attack import canonical

class Claims(unittest.TestCase):
    def test_signed_c_claim_matches_python_canonical(self):
        p=subprocess.run([str(HERE/'build/runtime_claim_unit')],text=True,capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        lines=dict(x.split(' ',1) for x in p.stdout.splitlines() if x.startswith('CROSS_LANGUAGE_'))
        pub=bytes.fromhex(lines['CROSS_LANGUAGE_PUB'])
        claim=json.loads(lines['CROSS_LANGUAGE_CLAIM'])
        sig=bytes.fromhex(claim.pop('signature_hex'))
        Ed25519PublicKey.from_public_bytes(pub).verify(sig,canonical(claim))
        self.assertEqual(claim['schema'],'hfx.ndr.runtime.claim.v1')
        self.assertEqual(claim['target']['port'],25565)
        self.assertEqual(claim['target']['kind'],'service')
        self.assertEqual(claim['vector'],'G02')
        self.assertEqual(claim['incident_epoch'],1)
        claim['target']['port']=25564
        with self.assertRaises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(pub).verify(sig,canonical(claim))
if __name__=='__main__':unittest.main()
