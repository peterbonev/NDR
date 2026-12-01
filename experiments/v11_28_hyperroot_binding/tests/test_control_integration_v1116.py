"""Full synthetic signed proof->IPC->C11 journal->root E2E; no real attack truth."""
from pathlib import Path
import json,os,socket,struct,subprocess,tempfile,time,unittest,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'tools'))
sys.path.insert(0,str(HERE/'tests'))
from test_qualification_v1113 import Bundle,frame,put
from test_live_pools import pcaps
from issue_proof_permit import issue
from inspect_root_export import inspect,Hold
from ndr_control_cli import request_claim,submit

class ControlIntegration(unittest.TestCase):
    engine=HERE/'build/ndr_live_pools_control'
    def capture_preflight(self,capture):
        """Optional qualification hook; default regression behavior unchanged."""
        return None
    def closed_export(self,capture,source_before,root,journal,pub,report):
        """Test-only hook after successful process exit and independent inspection."""
        pass

    def test_synthetic_external_proof_transport_and_durable_root(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            b=Bundle(base)
            privdir=base/'private';privdir.mkdir(mode=0o700)
            runtime=Ed25519PrivateKey.generate()
            bridge=Ed25519PrivateKey.generate()
            rkey=privdir/'runtime_key';bkey=privdir/'bridge_key';pub=privdir/'bridge_pub'
            for path,key in ((rkey,runtime),(bkey,bridge)):
                path.write_bytes(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
                path.chmod(0o600)
            pubkey=bridge.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            pub.write_bytes(pubkey);pub.chmod(0o600)
            # Keep source PCAP strictly local, not in publication.
            capture=base/'traffic.pcap';capture.write_bytes(pcaps([frame()]*4800))
            source_before=self.capture_preflight(capture)
            sock=privdir/'proof.sock';claim=privdir/'claim.sock'
            journal=privdir/'evidence.bin';root=privdir/'root.bin'
            cmd=[str(self.engine),'--pcap',str(capture),
                 '--slots','8192','--reorder-ms','0','--pace-us','600',
                 '--candidate-gates','--candidate-pps','10',
                 '--candidate-min-bytes','256','--candidate-peer-bits','1',
                 '--control-socket',str(sock),'--control-pubkey',str(pub),
                 '--control-journal',str(journal),'--control-root',str(root),
                 '--claim-socket',str(claim),'--runtime-key',str(rkey)]
            p=subprocess.Popen(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+8
                while time.monotonic()<deadline and (not sock.exists() or not claim.exists()):
                    self.assertIsNone(p.poll(), 'runtime exited before control startup')
                    time.sleep(.005)
                self.assertTrue(sock.exists() and claim.exists())
                # The detached operator client discovers the incident by
                # canonical victim key, then requests a runtime-signed claim.
                claim_doc=None
                while time.monotonic()<deadline and claim_doc is None:
                    try:claim_doc=request_claim(claim,b.root/'candidate.json')
                    except RuntimeError:time.sleep(.02)
                self.assertIsNotNone(claim_doc,'candidate not available before capture finished')
                self.assertEqual(claim_doc['candidate_id'],b.candidate['candidate_id'])
                runtime_claim=base/'runtime_claim.json';put(runtime_claim,claim_doc)
                permit=issue(bundle=b.root/'bundle.json',trust=b.trust_file,
                    runtime_claim_path=runtime_claim,
                    runtime_public_key_hex=runtime.public_key().public_bytes(
                        Encoding.Raw,PublicFormat.Raw).hex(),
                    bridge_private_key_path=bkey,now_unix_ns=time.time_ns(),ttl_seconds=60)
                self.assertEqual(len(permit),242)
                permit_file=base/'permit.bin';permit_file.write_bytes(permit)
                self.assertEqual(submit(sock,permit_file),'MAILBOX_SUBMITTED_NOT_ADMITTED')
                output,err=p.communicate(timeout=30)
                self.assertEqual(p.returncode,0,err)
                obj=json.loads(output)
                self.assertEqual(obj['recorded'],4800)
                self.assertTrue(obj['equal_track_count'])
                self.assertEqual(obj['pool_drops'],0)
                self.assertEqual(obj['proof_admission']['runtime_claims'],1)
                self.assertGreaterEqual(obj['proof_admission']['incident_lookups'],1)
                self.assertEqual(obj['proof_admission']['permits_admitted'],1)
                self.assertEqual(obj['proof_admission']['root_records'],1)
                self.assertFalse(obj['proof_admission']['auto_mitigation'])
                self.assertFalse(obj['proof_admission']['degraded'])
                proof=inspect(root,pubkey,journal)
                self.assertEqual(proof['status'],'PASS')
                self.assertEqual(proof['pattern_roots']['G02'],1)
                self.closed_export(capture,source_before,root,journal,pub,obj)
                # Negative controls: mismatched signer, journal and torn tail.
                with self.assertRaises(Hold):inspect(root,b'\0'*32,journal)
                orig=root.read_bytes()
                root.write_bytes(orig+b'X')
                with self.assertRaises(Hold):inspect(root,pubkey,journal)
                root.write_bytes(orig)
                orig_j=journal.read_bytes()
                journal.write_bytes(orig_j[:-1])
                with self.assertRaises(Hold):inspect(root,pubkey,journal)
                # Attestation remains a synthetic independent laboratory fixture.
            finally:
                if p.poll() is None:
                    p.kill();p.communicate(timeout=10)

if __name__=='__main__':unittest.main()
