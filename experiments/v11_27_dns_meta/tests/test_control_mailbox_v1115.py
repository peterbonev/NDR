"""V11.15 regression for isolated cold mailbox and private append-only arena."""
import subprocess
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
class ColdMailboxRegression(unittest.TestCase):
    def test_native(self):
        p=subprocess.run([str(ROOT/'build/control_mailbox_unit')],text=True,capture_output=True,timeout=25)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn('control_mailbox_unit PASS',p.stdout)
    def test_ubsan(self):
        p=subprocess.run([str(ROOT/'build/control_mailbox_unit_ubsan')],text=True,capture_output=True,timeout=25)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn('control_mailbox_unit PASS',p.stdout)
    def test_hot_binary_does_not_link_crypto(self):
        p=subprocess.run(['ldd',str(ROOT/'build/ndr_live_pools')],capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertNotIn('libcrypto',p.stdout)
        self.assertNotIn('libssl',p.stdout)
if __name__=='__main__':unittest.main()
