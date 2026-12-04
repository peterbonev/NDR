#!/usr/bin/env python3
"""Offline-only full-engine qualification runner. Selftest is NOT engine evidence."""
import argparse, copy, hashlib, json, os, pathlib, struct, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
COMMIT = '5e1b69a46e4a50ea3934e9c84ddfbd67a3597224'
BASE_BLOB = '11a0011f2dff995765bb14554a2a91a9bedd2e0f'
DLTS = (1, 113, 276, 101)
MASK = (1 << 64) - 1


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def verify(src, baseline=False):
    for line in (HERE / 'SOURCE_BLOBS').read_text().splitlines():
        expected, name = line.split()
        if baseline and name == 'ndr_live_pools.c':
            expected = BASE_BLOB
        require(blob((src / name).read_bytes()) == expected, 'source drift: ' + name)


def csum(data):
    if len(data) % 2:
        data += b'\0'
    n = sum(struct.unpack('!' + 'H' * (len(data)//2), data))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return (~n) & 65535


def frame(dlt, i):
    v = 6 if i & 2 else 4
    tcp = not (i & 1)
    proto = 6 if tcp else 17
    depth = 0 if dlt == 101 else (i // 4) % 5
    src = bytes((192, 0, 2, 1 + i % 200)) if v == 4 else bytes.fromhex('20010db8000000000000000000000001')
    dst = bytes((198, 51, 100, 8)) if v == 4 else bytes.fromhex('20010db8000000000000000000000002')
    if tcp:
        l4 = struct.pack('!HHIIBBHHH', 20000 + i % 1000, 8080, i, 0, 0x50, 2, 4096, 0, 0)
        off = 16
    else:
        l4 = struct.pack('!HHHH', 20000 + i % 1000, 9000, 12, 0) + b'TEST'
        off = 6
    pseudo = src + dst + (struct.pack('!BBH', 0, proto, len(l4)) if v == 4 else struct.pack('!I3xB', len(l4), proto))
    l4 = l4[:off] + struct.pack('!H', csum(pseudo + l4) or 65535) + l4[off+2:]
    if v == 4:
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), i & 65535, 0, 64, proto, 0, src, dst)
        ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    else:
        ip = struct.pack('!IHBB16s16s', 0x60000000, len(l4), proto, 64, src, dst)
    types = [0x88a8 if j == 0 and depth > 1 else 0x8100 for j in range(depth)] + [0x0800 if v == 4 else 0x86dd]
    t = struct.pack('!H', types[0])
    if dlt == 1:
        l2 = bytes.fromhex('020000000002020000000001') + t
    elif dlt == 113:
        l2 = struct.pack('!HHH8s', 0, 1, 6, bytes(8)) + t
    elif dlt == 276:
        l2 = t + struct.pack('!HIHBB8s', 0, 1, 1, 0, 6, bytes(8))
    else:
        l2 = b''
    for j in range(depth):
        l2 += struct.pack('!HH', (j + 1) | ((i % 8) << 13), types[j+1])
    return l2 + ip + l4


def block(kind, body):
    n = len(body) + 12
    require(n % 4 == 0, 'unaligned PCAPNG block')
    return struct.pack('<II', kind, n) + body + struct.pack('<I', n)


def fixtures(out):
    out.mkdir()
    classic = []
    for dlt in DLTS:
        p = out / ('dlt%d.pcap' % dlt)
        with p.open('wb') as f:
            f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
            for i in range(128):
                b = frame(dlt, i)
                f.write(struct.pack('<IIII', 1700000000, i*1000, len(b), len(b)) + b)
        classic.append(p)
    p = out / 'mixed.pcapng'
    with p.open('wb') as f:
        f.write(block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1)))
        for dlt in DLTS:
            f.write(block(1, struct.pack('<HHI', dlt, 0, 65535)))
        for i in range(128):
            for j,dlt in enumerate(DLTS):
                b = frame(dlt, i)
                t = 1700000000000000 + i*1000 + j
                f.write(block(6, struct.pack('<IIIII', j, t>>32, t&0xffffffff, len(b), len(b)) + b + bytes((-len(b))%4)))
    churn = out / 'churn.pcap'
    with churn.open('wb') as f:
        f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(8192):
            b = frame(1, i)
            f.write(struct.pack('<IIII', 1700000000+i//1000, (i%1000)*1000, len(b), len(b)) + b)
    bad = out / 'truncated.pcap'
    bad.write_bytes(classic[0].read_bytes()[:-1])
    return classic, p, churn, bad


def packets(path):
    """Independent reader for these narrowly specified little-endian fixtures."""
    b = path.read_bytes()
    if path.suffix == '.pcap':
        require(len(b)>=24 and b[:4]==bytes.fromhex('d4c3b2a1'), 'bad classic header')
        dlt = struct.unpack_from('<I', b, 20)[0]
        at = 24
        while at < len(b):
            require(len(b)-at>=16, 'truncated record header')
            _,frac,n,wire = struct.unpack_from('<IIII',b,at)
            at += 16
            require(n==wire and n>0 and frac<1000000 and n<=len(b)-at, 'bad record extent')
            yield dlt, b[at:at+n], wire
            at += n
    else:
        at, links = 0, []
        while at < len(b):
            require(len(b)-at>=12,'short block')
            kind,n = struct.unpack_from('<II',b,at)
            require(n>=12 and n%4==0 and n<=len(b)-at and struct.unpack_from('<I',b,at+n-4)[0]==n,'bad block extent')
            if kind==0x0a0d0d0a:
                require(n==28 and struct.unpack_from('<I',b,at+8)[0]==0x1a2b3c4d,'bad section')
                links=[]
            elif kind==1:
                require(n==20,'bad IDB')
                links.append(struct.unpack_from('<H',b,at+8)[0])
            elif kind==6:
                require(n>=32,'short EPB')
                j,_,_,cap,wire=struct.unpack_from('<IIIII',b,at+8)
                require(j<len(links) and cap==wire and cap>0 and 32+(cap+3)//4*4==n,'bad EPB')
                yield links[j],b[at+28:at+28+cap],wire
            else:
                raise ValueError('unexpected fixture block')
            at += n


def oracle(paths):
    e=dict(records=0,bytes=0,tagged=0,syn=0,ng=0,checksum=0)
    for path in paths:
        for dlt,b,wire in packets(path):
            off,tpos={1:(14,12),113:(16,14),276:(20,0),101:(0,None)}[dlt]
            depth=0
            if tpos is not None:
                et=int.from_bytes(b[tpos:tpos+2],'big')
                while et in (0x8100,0x88a8,0x9100):
                    depth+=1
                    et=int.from_bytes(b[off+2:off+4],'big');off+=4
                require(depth<=4 and et in (0x800,0x86dd),'unexpected L2')
                require((b[off]>>4)==(4 if et==0x800 else 6),'EtherType mismatch')
            v=b[off]>>4
            if v==4:
                size=(b[off]&15)*4; proto=b[off+9]
                require(csum(b[off:off+size])==0 and int.from_bytes(b[off+2:off+4],'big')==len(b)-off,'bad IPv4')
                addresses=b[off+12:off+20]
            else:
                require(v==6 and int.from_bytes(b[off+4:off+6],'big')==len(b)-off-40,'bad IPv6')
                size=40;proto=b[off+6];addresses=b[off+8:off+40]
            payload=b[off+size:]
            pseudo=addresses+(struct.pack('!BBH',0,proto,len(payload)) if v==4 else struct.pack('!I3xB',len(payload),proto))
            require(csum(pseudo+payload)==0,'bad transport checksum')
            require(proto in (6,17),'unexpected transport')
            if proto==17:
                require(int.from_bytes(payload[4:6],'big')==len(payload),'bad UDP length')
            e['records']+=1;e['bytes']+=wire;e['tagged']+=bool(depth);e['syn']+=proto==6 and payload[13]&18==2;e['ng']+=path.suffix=='.pcapng'
    for seq in range(1,e['records']+1):
        e['checksum'] ^= (seq*11400714819323198485)&MASK
    return e


def check_report(r,e,clock,l7,strict_order):
    def eq(obj,key,value):
        require(key in obj and type(obj[key]) is type(value) and obj[key]==value,'report mismatch: '+key+' expected '+str(value))
    eq(r,'status','COMPLETE');eq(r,'completion_failures',0)
    for k in ('pool_drops','capture_errors','clock_failures','kernel_drops','invalid_network_headers','source_snaplen_truncated_records'):
        eq(r,k,0)
    eq(r,'recorded',e['records']);eq(r['immediate'],'packets',e['records']);eq(r['immediate'],'bytes',e['bytes']);eq(r['immediate'],'tcp_syn',e['syn'])
    eq(r['vlan'],'tagged_packets',e['tagged']);eq(r['vlan'],'rejected_l2',0);eq(r['vlan'],'rejected_ip',0)
    eq(r['capture_formats'],'direct_native_pcapng_packets',e['ng'])
    eq(r['retirement'],'incomplete_slots_at_eof',0);eq(r['retirement'],'errors',0)
    for k in ('generation_exhausted_probes','pin_exhausted_probes','eof_stalls'):
        eq(r['slot_leases'],k,0)
    eq(r,'ordering_clock','original_pcap_timestamp' if clock=='capture' else 'local_receive_monotonic')
    require(len(r['tracks'])==2,'missing track')
    for t in r['tracks']:
        for k in ('packets','bytes','syn','checksum'):
            eq(t,k,e['records'] if k=='packets' else e[k])
        require(sum(sh['packets'] for sh in t['shards'])==e['records'],'shard count mismatch')
        if strict_order: eq(t,'out_of_order',0)
    if clock=='capture': eq(r['time_directory'],'assigned',0)
    else: require(type(r['time_directory']['assigned']) is int and r['time_directory']['assigned']>0,'receive wheel not exercised')
    if l7!='none':
        eq(r['l7'],'reference_gaps',0);eq(r['l7'],'read_errors',0);eq(r['l7'],'pending_overflow',0)
        eq(r['l7']['flow_accounting'],'input_packets',e['records']);eq(r['l7']['flow_accounting'],'accounted_packets',e['records'])
    if l7=='memory':
        f=r['frame_pool'];eq(f,'stored',e['syn']);eq(f,'remaining_live',0);eq(f,'read_failures',0);eq(f,'admission_misses',0);eq(f,'free_slots',f['slots'])


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def execute(cmd, dest, timeout=120):
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1',TSAN_OPTIONS='halt_on_error=1')
    with (dest.with_suffix('.stdout')).open('wb') as a,(dest.with_suffix('.stderr')).open('wb') as b:
        return subprocess.run([str(x) for x in cmd],stdout=a,stderr=b,timeout=timeout,env=env).returncode


def run(repo,out,tsan=False):
    srcs={arm:repo/'experiments'/('v11_30_vlan5u_engine' if arm=='baseline' else 'v11_30_vlan5v_engine')/'src' for arm in ('baseline','candidate')}
    for arm,src in srcs.items(): verify(src,arm=='baseline')
    classic,mixed,churn,bad=fixtures(out/'fixtures')
    before={p:digest(p) for p in [*classic,mixed,churn,bad]}
    cases=[(name,paths,clock,l7,shards,False) for name,paths in [('classic',classic),('mixed',[mixed])] for clock in ('capture','receive') for l7 in ('none','file','memory') for shards in (1,4)]
    cases.append(('churn',[churn],'receive','none',2,True))
    rows=[]
    builds=[('native',['-O2']),('ubsan',['-O1','-g','-fsanitize=undefined','-fno-sanitize-recover=all']),('asan',['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-pie','-no-pie'])]
    if tsan: builds.append(('tsan',['-O1','-g','-fsanitize=thread','-fno-pie','-no-pie']))
    for arm,src in srcs.items():
        for mode,flags in builds:
            folder=out/arm/mode;folder.mkdir(parents=True)
            binary=folder/'engine'
            rc=execute([os.environ.get('CC','gcc'),'-std=c11','-Wall','-Wextra','-Werror','-pedantic','-pthread',*flags,src/'ndr_live_pools.c','-lm','-o',binary],folder/'build')
            require(rc==0,arm+' '+mode+' build failed')
            for name,paths,clock,l7,shards,stress in cases:
                dest=folder/f'{name}_{clock}_{l7}_{shards}'
                args=[binary,'--mode','fast','--slots','1024' if stress else '4096','--shards',str(shards),'--sort-clock',clock,'--rate-clock','capture','--history-clock','capture','--reorder-ms','0' if stress else '60000']
                if stress: args+=['--pace-us','100']
                if l7=='file': args+=['--l7']
                if l7=='memory': args+=['--l7-memory','--frame-slots','512']
                for p in paths: args+=['--pcap',p]
                row=dict(arm=arm,mode=mode,case=dest.name,status='HOLD')
                try:
                    require(execute(args,dest)==0,'engine returned failure')
                    r=json.loads(dest.with_suffix('.stdout').read_text())
                    check_report(r,oracle(paths),clock,l7,not stress)
                    row['status']='PASS'
                except (ValueError,KeyError,TypeError,OSError,subprocess.TimeoutExpired) as exc: row['reason']=str(exc)
                rows.append(row)
            # A corrupted source must not look complete; default forensic remains closed.
            for name,args in [('bad',[binary,'--mode','fast','--pcap',bad]),('forensic_default',[binary,'--pcap',classic[0]])]:
                dest=folder/name; row=dict(arm=arm,mode=mode,case=name,status='HOLD')
                try:
                    rc=execute(args,dest)
                    if name=='bad':
                        r=json.loads(dest.with_suffix('.stdout').read_text());require(rc==1 and r['status']=='INCOMPLETE' and r['capture_errors']>0,'bad PCAP not rejected')
                    else: require(rc==2 and 'HOLD: forensic-default' in dest.with_suffix('.stderr').read_text(),'forensic default not closed')
                    row['status']='PASS'
                except (ValueError,KeyError,TypeError,OSError,subprocess.TimeoutExpired) as exc: row['reason']=str(exc)
                rows.append(row)
    for arm,src in srcs.items(): verify(src,arm=='baseline')
    require(all(digest(p)==v for p,v in before.items()),'capture file mutation')
    summary=dict(candidate_commit=COMMIT,baseline_commit='4e358f971ef8975758057a450a619cd1f956327f',fixture_sha256={p.name:v for p,v in before.items()},results=rows,status='PASS' if all(x['status']=='PASS' for x in rows if x['arm']=='candidate') else 'HOLD')
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(summary['status'],len(rows),'engine cases; inspect summary.json (synthetic only)')
    return 0 if summary['status']=='PASS' else 1


def selftest():
    with tempfile.TemporaryDirectory() as td:
        classic,mixed,churn,bad=fixtures(pathlib.Path(td)/'fixtures')
        e=oracle(classic);m=oracle([mixed]);c=oracle([churn])
        require(e==dict(records=512,bytes=32880,tagged=300,syn=256,ng=0,checksum=e['checksum']),'fixture totals')
        require(m==dict(e,ng=512),'mixed PCAPNG parity')
        require(c['records']==8192 and c['syn']==4096,'churn counts')
        print('FIXTURE',e,m,c)
        try: oracle([bad])
        except ValueError: pass
        else: raise ValueError('truncated fixture admitted')
        # Mock report exercises checker only, never counts as engine evidence.
        t=dict(packets=e['records'],bytes=e['bytes'],syn=e['syn'],checksum=e['checksum'],out_of_order=0,shards=[dict(packets=e['records'])])
        r=dict(status='COMPLETE',completion_failures=0,pool_drops=0,capture_errors=0,clock_failures=0,kernel_drops=0,invalid_network_headers=0,source_snaplen_truncated_records=0,recorded=e['records'],immediate=dict(packets=e['records'],bytes=e['bytes'],tcp_syn=e['syn']),vlan=dict(tagged_packets=e['tagged'],rejected_l2=0,rejected_ip=0),capture_formats=dict(direct_native_pcapng_packets=0),retirement=dict(incomplete_slots_at_eof=0,errors=0),slot_leases=dict(generation_exhausted_probes=0,pin_exhausted_probes=0,eof_stalls=0),ordering_clock='local_receive_monotonic',time_directory=dict(assigned=e['records']),tracks=[copy.deepcopy(t),copy.deepcopy(t)],l7=dict(reference_gaps=0,read_errors=0,pending_overflow=0,flow_accounting=dict(input_packets=e['records'],accounted_packets=e['records'])),frame_pool=dict(stored=e['syn'],remaining_live=0,read_failures=0,admission_misses=0,free_slots=512,slots=512))
        check_report(r,e,'receive','memory',True)
        mutations=[('status',),('recorded',),('pool_drops',),('tracks',0,'checksum'),('tracks',1,'packets'),('tracks',0,'out_of_order'),('retirement','errors'),('retirement','incomplete_slots_at_eof'),('slot_leases','eof_stalls'),('vlan','tagged_packets'),('frame_pool','remaining_live'),('frame_pool','free_slots'),('l7','reference_gaps'),('capture_formats','direct_native_pcapng_packets'),('time_directory','assigned')]
        for path in mutations:
            x=copy.deepcopy(r);parent=x
            for k in path[:-1]:parent=parent[k]
            parent[path[-1]]=None
            try: check_report(x,e,'receive','memory',True)
            except (ValueError,KeyError,TypeError): pass
            else: raise ValueError('undetected mutation: '+str(path))
        print('PASS checker selftest:',len(mutations),'rejected mock report mutations; NOT engine execution')


def main():
    p=argparse.ArgumentParser();p.add_argument('--repo',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path);p.add_argument('--selftest',action='store_true');p.add_argument('--tsan',action='store_true');a=p.parse_args()
    if a.selftest: selftest();return 0
    if not a.repo or not a.out: p.error('--repo and --out are required for engine execution')
    try:
        a.out.mkdir();return run(a.repo.resolve(),a.out.resolve(),a.tsan)
    except (OSError,ValueError,KeyError,subprocess.TimeoutExpired) as exc:
        print('HOLD:',exc,file=sys.stderr);return 2


if __name__=='__main__': sys.exit(main())
