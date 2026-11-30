"""V11.20 cold HyperROOT NDR root importer: signature, journal and O(1) ordinal tests."""
import ctypes,hashlib,json,os,struct,subprocess,tempfile,unittest,zlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/hr_ndr_absorb'
UBSAN=ROOT/'build/hr_ndr_absorb_ubsan'
ROOTS={1:0x4e440101,2:0x4e440102,4:0x4e440104}

def b32(n):return struct.pack('!I',n)
def b64(n):return struct.pack('!Q',n)
def crc(b):return b32(zlib.crc32(b)&0xffffffff)
def fixture(directory,vecs=(2,),seed=7):
    p=Path(directory);pr=Ed25519PrivateKey.from_private_bytes(bytes([seed])*32)
    pub=pr.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    nonce=bytes(range(16));journal_id=bytes(range(16,32))
    pb=p/'key.pub';pb.write_bytes(pub);pb.chmod(0o600)
    boot=bytearray(64);boot[:8]=b'HFXJ15\0\1';boot[16:32]=journal_id;boot[60:64]=crc(boot[:60])
    rboot=bytearray(128);rboot[:8]=b'HFXNR16\1';rboot[8:16]=b32(128)+b32(512)
    rboot[16:32]=bytes(range(32,48));rboot[32:48]=journal_id;rboot[48:64]=nonce
    for i,root in enumerate(ROOTS.values()):rboot[64+i*4:68+i*4]=b32(root)
    rboot[124:128]=crc(rboot[:124])
    prev=b'\0'*32;counts={v:0 for v in ROOTS};jrecords=[];rrecords=[]
    for i,v in enumerate(vecs):
        counts[v]+=1;root=ROOTS[v];slot=i+3;gen=11+i;epoch=101+i
        wire=bytearray(178);wire[:8]=b'HFXP14\0\1';wire[8:24]=nonce
        wire[24:28]=b32(slot);wire[28:36]=b64(gen);wire[36:44]=b64(epoch)
        wire[44:48]=bytes([v,4,6,2]);wire[48:50]=b32(80)[2:];wire[50:54]=bytes([10,0,0,8]);
        wire[66:74]=b64(1_800_000_000_000_000_000);wire[74:82]=b64(1_800_000_300_000_000_000)
        wire[82:114]=b'3'*32;wire[114:146]=b'5'*32;wire[146:178]=b'7'*32
        permit=bytes(wire)+pr.sign(bytes(wire));digest=hashlib.sha256(permit).digest()
        utc=b64(1_800_000_100_000_000_000)
        for stage in (1,2):
            record=bytearray(256);record[:8]=b'HFXR15\0\1';record[8]=stage
            record[12:32]=permit[24:44];record[32:48]=nonce;record[48:56]=utc
            record[56:152]=permit[82:178];record[176:208]=digest
            record[208:212]=b32(0);record[212:220]=b64(len(jrecords)+1)
            record[252:256]=crc(record[:252]);jrecords.append(bytes(record))
        record=bytearray(512);record[:8]=b'HFXNRR1\x06';record[8:12]=b32(root)
        record[12]=v;record[13]=1;record[16:24]=b64(i+1)
        record[24:32]=b64((root<<32)|counts[v]);record[32:40]=b64(len(jrecords))
        record[40:48]=b64(epoch);record[48:56]=b64(gen);record[56:60]=b32(slot)
        record[60:76]=nonce;record[76:84]=utc;record[96:338]=permit
        record[338:370]=prev;record[370:402]=hashlib.sha256(record[:370]).digest()
        record[508:512]=crc(record[:508]);prev=record[370:402];rrecords.append(bytes(record))
    rootfile=p/'ndr_root.bin';rootfile.write_bytes(bytes(rboot)+b''.join(rrecords));rootfile.chmod(0o600)
    journal=p/'ndr_journal.bin';journal.write_bytes(bytes(boot)+b''.join(jrecords));journal.chmod(0o600)
    dest=p/'hr';dest.mkdir(mode=0o700)
    return rootfile,journal,pb,dest

def run(paths,binfile=BIN):
    v=subprocess.run([str(binfile),*[str(x) for x in paths]],capture_output=True,text=True,timeout=12)
    return v,json.loads(v.stdout) if v.returncode==0 else None

class Absorb(unittest.TestCase):
    def test_import_idempotent_and_direct_address(self):
        with tempfile.TemporaryDirectory() as d:
            paths=fixture(d,(2,1,2,4,4))
            p,a=run(paths);self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(a['added'],{'G01':1,'G02':2,'G04':2})
            p,b=run(paths);self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(b['added'],{'G01':0,'G02':0,'G04':0})
            f=(paths[3]/'ndr_g02.bin').read_bytes();self.assertEqual(len(f),128+2*640)
            for i in range(2):
                rec=f[128+i*640:128+(i+1)*640]
                self.assertEqual(rec[:8],b'HRNDRR20')
                self.assertEqual(struct.unpack_from('!Q',rec,24)[0],(ROOTS[2]<<32)|(i+1))
                self.assertEqual(rec[608:640],hashlib.sha256(rec[:608]).digest())

    def test_reject_bad_key_and_corrupted_journal(self):
        with tempfile.TemporaryDirectory() as d:
            paths=fixture(d,(2,))
            root,journal,key,dest=paths
            key.write_bytes(bytes([99])*32)
            p,_=run(paths);self.assertNotEqual(p.returncode,0)
            self.assertEqual(list(dest.iterdir()),[])  # reject before publication
            journal.write_bytes(journal.read_bytes()[:-1]+b'X')
            p,_=run(paths);self.assertNotEqual(p.returncode,0)

    def test_torn_destination_holds_not_repairs(self):
        with tempfile.TemporaryDirectory() as d:
            paths=fixture(d,(4,2))
            p,_=run(paths);self.assertEqual(p.returncode,0,p.stderr)
            f=paths[3]/'ndr_g04.bin';f.write_bytes(f.read_bytes()+b'BAD')
            p,_=run(paths);self.assertNotEqual(p.returncode,0)
            self.assertTrue(f.read_bytes().endswith(b'BAD'))

    def test_native_linkable_api_and_direct_read(self):
        lib=ctypes.CDLL(str(ROOT/'build/libhr_ndr_evidence.so'))
        class Report(ctypes.Structure):
            _fields_=[('source_records',ctypes.c_uint64),('added_g01',ctypes.c_uint64),
                      ('added_g02',ctypes.c_uint64),('added_g04',ctypes.c_uint64)]
        lib.hr_ndr_import_verified.argtypes=[ctypes.c_char_p]*4+[ctypes.POINTER(Report)]
        lib.hr_ndr_import_verified.restype=ctypes.c_int
        lib.hr_ndr_read_record.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p]
        lib.hr_ndr_read_record.restype=ctypes.c_int
        with tempfile.TemporaryDirectory() as d:
            paths=fixture(d,(2,4,2))
            report=Report()
            self.assertEqual(lib.hr_ndr_import_verified(*(str(x).encode() for x in paths),ctypes.byref(report)),0)
            self.assertEqual((report.source_records,report.added_g02,report.added_g04),(3,2,1))
            output=(ctypes.c_ubyte*512)()
            key=(ctypes.c_ubyte*32).from_buffer_copy(paths[2].read_bytes())
            fn=str(paths[3]/'ndr_g02.bin').encode()
            self.assertEqual(lib.hr_ndr_read_record(fn,key,ROOTS[2],2,output),0)
            self.assertEqual(struct.unpack_from('!Q',output,24)[0],(ROOTS[2]<<32)|2)
            self.assertNotEqual(lib.hr_ndr_read_record(fn,key,ROOTS[2],3,output),0)
            forged=(ctypes.c_ubyte*32).from_buffer_copy(bytes([99])*32)
            self.assertNotEqual(lib.hr_ndr_read_record(fn,forged,ROOTS[2],1,output),0)

    def test_ubsan(self):
        with tempfile.TemporaryDirectory() as d:
            paths=fixture(d,(1,2,4))
            p,a=run(paths,UBSAN);self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(sum(a['added'].values()),3)

if __name__=='__main__':unittest.main()
