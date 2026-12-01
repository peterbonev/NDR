#!/usr/bin/env python3
"""Independent bounded capture accounting for the offline qualification gate.
Counts container records, not decoded packets or attack labels. Strict subset:
classic PCAP 2.4 and timestamped PCAPNG EPBs with supported link types.
"""
import argparse
import json
import os
import stat
import struct
import zlib
from pathlib import Path

MAX_FRAME=16*1024*1024
MAX_BLOCK=MAX_FRAME+8192
DLTS={1,101,113,276}
MAGICS={b'\xd4\xc3\xb2\xa1':('<',10**6),b'\xa1\xb2\xc3\xd4':('>',10**6),b'\x4d\x3c\xb2\xa1':('<',10**9),b'\xa1\xb2\x3c\x4d':('>',10**9)}

class InventoryHold(ValueError):
    pass

def need(ok,reason):
    if not ok:raise InventoryHold(reason)

def exact(f,n):
    b=f.read(n);need(len(b)==n,'TRUNCATED_CAPTURE');return b

def fingerprint(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def account(result,cap,wire,snap):
    need(0<wire and cap<=wire and cap<=MAX_FRAME and (snap==0 or cap<=snap),'INVALID_FRAME_LENGTH')
    result['records']+=1;result['wire_bytes']+=wire;result['captured_bytes']+=cap
    result['truncated_records']+=int(cap<wire)

def classic(f,magic,result):
    endian,units=MAGICS[magic]
    major,minor,_,_,snap,dlt=struct.unpack(endian+'HHIIII',exact(f,20))
    need((major,minor)==(2,4) and 0<snap<=MAX_FRAME and dlt in DLTS,'UNSUPPORTED_PCAP_HEADER')
    result['format']='pcap';result['link_types']=[dlt]
    while True:
        h=f.read(16)
        if not h:break
        need(len(h)==16,'TRUNCATED_RECORD_HEADER')
        _,frac,cap,wire=struct.unpack(endian+'IIII',h)
        need(frac<units,'INVALID_TIMESTAMP')
        account(result,cap,wire,snap);exact(f,cap)

def options(b,start,endian):
    while start<len(b):
        need(len(b)-start>=4,'TRUNCATED_OPTION')
        code,n=struct.unpack_from(endian+'HH',b,start);start+=4
        if code==0:
            need(n==0 and start==len(b),'INVALID_END_OPTION');return
        pad=(n+3)&~3;need(pad<=len(b)-start,'TRUNCATED_OPTION')
        yield code,b[start:start+n];start+=pad

def pcapng(f,result):
    endian=None;interfaces=[];links=set()
    result['format']='pcapng'
    while True:
        h=f.read(8)
        if not h:break
        need(len(h)==8,'TRUNCATED_BLOCK_HEADER')
        section=h[:4]==b'\x0a\x0d\x0d\x0a';prefix=b''
        if section:
            prefix=exact(f,4)
            need(prefix in (b'\x4d\x3c\x2b\x1a',b'\x1a\x2b\x3c\x4d'),'INVALID_BYTE_ORDER')
            endian='<' if prefix[0]==0x4d else '>'
        need(endian is not None,'MISSING_SECTION')
        kind,n=struct.unpack(endian+'II',h)
        need(12+len(prefix)<=n<=MAX_BLOCK and n%4==0,'INVALID_BLOCK_LENGTH')
        body=prefix+exact(f,n-12-len(prefix));trailer=exact(f,4)
        need(struct.unpack(endian+'I',trailer)[0]==n,'BLOCK_LENGTH_MISMATCH')
        if section:
            need(len(body)>=16 and struct.unpack_from(endian+'HH',body,4)==(1,0),'UNSUPPORTED_SECTION')
            list(options(body,16,endian));interfaces=[];result['sections']+=1
        elif kind==1:
            need(len(body)>=8 and len(interfaces)<64,'INVALID_INTERFACE')
            link,_,snap=struct.unpack_from(endian+'HHI',body)
            need(link in DLTS and snap<=MAX_FRAME,'UNSUPPORTED_INTERFACE')
            units=10**6;offset=0
            for code,b in options(body,8,endian):
                if code==9:
                    need(len(b)==1 and (b[0]&127)<=(29 if b[0]&128 else 9),'INVALID_RESOLUTION')
                    units=(2 if b[0]&128 else 10)**(b[0]&127)
                elif code==14:
                    need(len(b)==8,'INVALID_TIMESTAMP_OFFSET');offset=struct.unpack(endian+'q',b)[0]
                    need(offset!=-(1<<63),'INVALID_TIMESTAMP_OFFSET')
            interfaces.append((snap,units,offset));links.add(link)
        elif kind==6:
            need(len(body)>=20,'INVALID_PACKET_BLOCK')
            i,hi,lo,cap,wire=struct.unpack_from(endian+'IIIII',body)
            need(i<len(interfaces),'UNKNOWN_INTERFACE');snap,units,offset=interfaces[i]
            sec=((hi<<32)|lo)//units;need(sec<=0xffffffff and 0<=sec+offset<=0xffffffff,'INVALID_TIMESTAMP')
            account(result,cap,wire,snap);end=20+((cap+3)&~3)
            need(end<=len(body),'TRUNCATED_PACKET_BLOCK');list(options(body,end,endian))
        elif kind in (2,3):
            raise InventoryHold('UNSUPPORTED_PACKET_BLOCK')
        else:result['opaque_blocks']+=1
    need(result['sections']>0 and result['records']>0,'EMPTY_PCAPNG')
    result['link_types']=sorted(links)

def inventory(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno());need(stat.S_ISREG(before.st_mode),'NOT_REGULAR_CAPTURE')
        result=dict(records=0,wire_bytes=0,captured_bytes=0,truncated_records=0,sections=0,opaque_blocks=0)
        magic=exact(f,4)
        if magic in MAGICS:classic(f,magic,result)
        elif magic==b'\x0a\x0d\x0d\x0a':f.seek(0);pcapng(f,result)
        else:raise InventoryHold('UNSUPPORTED_MAGIC')
        need(fingerprint(before)==fingerprint(os.fstat(f.fileno()))==fingerprint(Path(path).lstat()),'CAPTURE_CHANGED')
        result['fingerprint']=list(fingerprint(before));return result

def check_report(v,source):
    def eq(actual,expected):return type(actual) is int and actual==expected
    need(eq(v['recorded'],source['records']),'SOURCE_RECORD_MISMATCH')
    need(eq(v['source_snaplen_truncated_records'],source['truncated_records']),'SOURCE_TRUNCATION_MISMATCH')
    need(eq(v['immediate']['packets'],source['records']) and eq(v['immediate']['bytes'],source['wire_bytes']),'SOURCE_IMMEDIATE_MISMATCH')
    need(len(v['tracks'])==2 and all(eq(t['packets'],source['records']) and eq(t['bytes'],source['wire_bytes']) for t in v['tracks']),'SOURCE_TRACK_MISMATCH')
    ng=v['capture_formats'];is_ng=source['format']=='pcapng'
    need(eq(ng['direct_native_pcapng_packets'],source['records'] if is_ng else 0) and eq(ng['native_pcapng_sections'],source['sections']) and eq(ng['opaque_blocks'],source['opaque_blocks']),'SOURCE_CONTAINER_MISMATCH')

def check_export_boot(root,journal):
    # Also validate empty exports: a zero count is not an integrity bypass.
    with root.open('rb') as f: r=exact(f,128)
    with journal.open('rb') as f:
        j=exact(f,64)
        need(zlib.crc32(j[:60])==struct.unpack_from('!I',j,60)[0],'JOURNAL_BOOT_CRC')
        seq=0
        while True:
            record=f.read(256)
            if not record:break
            seq+=1
            need(len(record)==256 and record[:8]==b'HFXR15\0\1' and zlib.crc32(record[:252])==struct.unpack_from('!I',record,252)[0] and struct.unpack_from('!Q',record,212)[0]==seq,'JOURNAL_RECORD_INVALID')
    need(struct.unpack_from('!II',r,8)==(128,512) and struct.unpack_from('!III',r,64)==(0x4e440101,0x4e440102,0x4e440104) and zlib.crc32(r[:124])==struct.unpack_from('!I',r,124)[0],'ROOT_BOOT_INVALID')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('capture',type=Path);a=p.parse_args()
    try:print(json.dumps({'status':'PASS',**inventory(a.capture)},sort_keys=True));return 0
    except (InventoryHold,OSError,ValueError) as e:print(json.dumps({'status':'HOLD','reason':str(e)}));return 1
if __name__=='__main__':raise SystemExit(main())
