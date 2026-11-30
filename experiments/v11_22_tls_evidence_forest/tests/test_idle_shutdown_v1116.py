"""An event-driven cold control worker MUST shut down without a periodic timer."""
from pathlib import Path
import json,subprocess,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_live_pools import pcaps,udp
from inspect_root_export import inspect

BASE=Path(__file__).resolve().parents[1]
BIN=BASE/'build/ndr_live_pools_control'

class IdleShutdown(unittest.TestCase):
    def test_idle_control_worker_stops_event_driven_and_does_not_promote(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            private=base/'private';private.mkdir(mode=0o700)
            key=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            keypath=private/'pubkey';keypath.write_bytes(key);keypath.chmod(0o600)
            sample=base/'normal.pcap';sample.write_bytes(pcaps([udp()]*70))
            sock=private/'ctrl.sock';root=private/'root.bin';journal=private/'journal.bin'
            args=[str(BIN),'--pcap',str(sample),'--slots','2048','--reorder-ms','0',
                '--candidate-gates','--candidate-pps','1000000','--control-socket',str(sock),
                '--control-pubkey',str(keypath),'--control-journal',str(journal),
                '--control-root',str(root)]
            p=subprocess.run(args,capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            out=json.loads(p.stdout)
            self.assertEqual(out['recorded'],70)
            self.assertEqual([t['packets'] for t in out['tracks']],[70,70])
            self.assertEqual(out['proof_admission']['permits_admitted'],0)
            self.assertEqual(out['proof_admission']['root_records'],0)
            self.assertFalse(out['proof_admission']['degraded'])
            self.assertEqual(inspect(root,key,journal)['status'],'PASS')
            self.assertFalse(sock.exists())

if __name__=='__main__':unittest.main()
