"""Read-only checksum, sequence and unfinished-intent inspector tests."""
import tempfile
import unittest
import zlib
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from inspect_evidence_arena import inspect

def be32(v):return v.to_bytes(4,'big')
def be64(v):return v.to_bytes(8,'big')
def boot():
    b=bytearray(64);b[:8]=b'HFXJ15\0\1';b[8:12]=be32(64);b[12:16]=be32(256)
    b[16:32]=b'example-slab-001';b[60:64]=be32(zlib.crc32(b[:60]));return b
def record(event,seq,token=b'A'*32,outcome=0):
    r=bytearray(256);r[:8]=b'HFXR15\0\1';r[8]=event
    r[176:208]=token;r[208:212]=be32(outcome);r[212:220]=be64(seq)
    r[252:256]=be32(zlib.crc32(r[:252]));return r
class ArenaInspect(unittest.TestCase):
    def evaluate(self,content):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'evidence.bin';p.write_bytes(content)
            return inspect(p)
    def test_completed_pair(self):
        x=self.evaluate(boot()+record(1,1)+record(2,2))
        self.assertEqual((x['durable_records'],x['admitted_outcomes'],x['unfinished_intent']),(2,1,False))
    def test_unfinished_is_hold(self):
        self.assertTrue(self.evaluate(boot()+record(1,1))['unfinished_intent'])
    def test_torn_tail_rejected(self):
        with self.assertRaisesRegex(ValueError,'torn'):
            self.evaluate(boot()+record(1,1)+b'abc')
    def test_final_without_prepare(self):
        with self.assertRaisesRegex(ValueError,'final without'):
            self.evaluate(boot()+record(2,1))
    def test_mismatch_digest_rejected(self):
        with self.assertRaisesRegex(ValueError,'final without'):
            self.evaluate(boot()+record(1,1)+record(2,2,b'B'*32))
    def test_missing_sequence_rejected(self):
        with self.assertRaisesRegex(ValueError,'out-of-order'):
            self.evaluate(boot()+record(1,3))
    def test_tampering_checksum_rejected(self):
        a=boot()+record(1,1);a[-45]^=1
        with self.assertRaisesRegex(ValueError,'checksum'):
            self.evaluate(a)
if __name__=='__main__':unittest.main()
