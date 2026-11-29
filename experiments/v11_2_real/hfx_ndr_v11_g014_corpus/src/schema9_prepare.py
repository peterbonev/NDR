#!/usr/bin/env python3
"""HF-X V11.1 offline Stage-1 evidence-to-sequence REFERENCE implementation.

Read-only: does not open sockets, replay traffic, run payloads or train SSM.
PCAP decode is performed by the V10-E3 packet-fact extractor. For each event
second and watermark, only packets with event_ts < second_end and
arrival_ts <= second_end+watermark may contribute. Missing real arrival_ts
is explicit: watermark measurement is unavailable (not assumed zero delay).

This is deliberately NOT the production C11 implementation.
"""
import argparse
import collections
import hashlib
import ipaddress
import json
import math
from pathlib import Path

VECTOR_IDS={'G01','G02','G04'}
ROLLUPS=(1,5,10,60,600)
WATERMARKS=(10,15)
KNOWN_UDP_RESPONSE_PORTS={19,53,123,137,161,389,1900,3702,11211,5683,5353}
NUMERIC_KEYS=('packets','bytes','incoming_packets','incoming_bytes','outgoing_packets',
              'outgoing_bytes','tcp_syn','tcp_synack','tcp_ack_only','tcp_rst','tcp_fin',
              'udp_incoming_packets','udp_outgoing_packets','udp_incoming_service_port_hints',
              'udp_incoming_service_hint_bytes','icmp_packets','gre_packets','esp_packets','fragment_packets','icmpv6_packets','missing_l4_port_packets','snaplen_truncated_packets')
MAX_FACTS=5_000_000


def digest_file(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()


def validate_episode(m):
    required=['episode_id','capture_group_id','split','pcap_sha256','protected_ips',
              'sensor_vantage','license','label_source','label_method','intervals']
    for key in required:
        if key not in m:raise ValueError(f'Missing episode field: {key}')
    if m['split'] not in ('train','dev','test'):raise ValueError('Invalid split')
    if len(m['pcap_sha256'])!=64 or any(c not in '0123456789abcdef' for c in m['pcap_sha256']):
        raise ValueError('PCAP sha256 required (lowercase hexadecimal)')
    if not m['capture_group_id'] or not m['episode_id']:raise ValueError('Empty episode identity')
    hosts={str(ipaddress.ip_address(a)) for a in m['protected_ips']}
    if not hosts:raise ValueError('Protected IP list cannot be empty')
    if m['label_method'] not in ('expert_packet_review','expert_flow_review',
                                 'verified_incident_interval','unverified_scenario'):
        raise ValueError('Unsupported label method')
    if not m['license'] or not m['label_source'] or not m['sensor_vantage']:
        raise ValueError('Missing provenance')
    ranges=[]
    for item in m['intervals']:
        start=float(item['start']);end=float(item['end']);kind=item['label']
        if not (math.isfinite(start) and math.isfinite(end) and start<end):
            raise ValueError('Invalid interval')
        if kind not in ('attack','benign','unknown'):raise ValueError('Bad label')
        ids=item.get('vectors',[])
        ports=item.get('scope_ports',[])
        if any(not isinstance(port,int) or not 0<=port<=65535 for port in ports):raise ValueError('Bad label scope port')
        if kind=='attack' and not ids:raise ValueError('Attack needs vector labels')
        if any(v not in VECTOR_IDS for v in ids):raise ValueError('Unsupported target vector')
        if kind!='attack' and ids:raise ValueError('Non-attack cannot contain attack labels')
        # Never allow filename/scenario-based ground truth to generate training labels.
        if m['label_method']=='unverified_scenario' and kind!='unknown':
            raise ValueError('Scenario descriptions cannot provide verified positives/negatives')
        ranges.append((start,end,kind,tuple(sorted(set(ids))),tuple(sorted(set(ports)))))
    # Reject conflicting overlaps, even if they would be resolved by precedence.
    for i,a in enumerate(ranges):
        for b in ranges[i+1:]:
            if max(a[0],b[0])<min(a[1],b[1]) and (a[2],a[3],a[4])!=(b[2],b[3],b[4]):
                raise ValueError('Conflicting or overlapping labels')
    return hosts,sorted(ranges)


def scope_key(p,hosts):
    src=str(ipaddress.ip_address(p['src_ip']));dst=str(ipaddress.ip_address(p['dst_ip']))
    if (src in hosts)==(dst in hosts):return None
    if dst in hosts:
        return dst, 'in', int(p['dst_port']), str(p['proto']).lower(), src, int(p['src_port'])
    return src, 'out', int(p['src_port']),str(p['proto']).lower(), dst, int(p['dst_port'])


def read_facts(path,hosts,max_facts):
    facts=[]; missing_arrivals=False;capture_errors=collections.Counter();prev_arrival=-math.inf
    with open(path,encoding='utf-8') as f:
        for lineno,line in enumerate(f,1):
            if not line.strip():continue
            if len(facts)>=max_facts:raise ValueError('Fact count bound: shard input')
            p=json.loads(line)
            if not math.isfinite(float(p['ts'])):raise ValueError('Non-finite packet timestamp')
            if float(p['ts'])<0:raise ValueError('Negative epoch timestamp')
            if 'arrival_ts' not in p:missing_arrivals=True
            else:
                x=float(p['arrival_ts'])
                if not math.isfinite(x) or x<0:raise ValueError('Non-finite arrival time')
                # Actual ingest order must not run backward.
                if x<prev_arrival:raise ValueError('Arrival clock not monotone in ingest order')
                prev_arrival=x
            try:k=scope_key(p,hosts)
            except (KeyError,ValueError) as e:raise ValueError(f'Bad packet fact line {lineno}: {e}') from e
            if k is None:continue
            host,direction,port,proto,peer,remote_port=k
            if proto not in ('tcp','udp','icmp','icmpv6','gre','esp','ipfrag'):
                capture_errors['unsupported_transport']+=1;continue
            size=int(p.get('wire_bytes',0))
            if size<0:raise ValueError('Negative packet length')
            if int(p.get('cap_bytes',size))<size:capture_errors['snaplen_truncated']+=1
            flags=int(p.get('tcp_flags',0))
            if not 0<=flags<=255:raise ValueError('Invalid TCP flags')
            facts.append({'ts':float(p['ts']),'arrival':float(p['arrival_ts']) if 'arrival_ts' in p else None,
                          'host':host,'direction':direction,'service_port':port,'proto':proto,
                          'peer':peer,'remote_port':remote_port,'wire_bytes':size,
                          'tcp_flags':flags,'l4_ports_observed':bool(p.get('l4_ports_observed',True)),
                          'snaplen_truncated':int(p.get('cap_bytes',size))<size})
    return facts,missing_arrivals,capture_errors


def summary(records,max_distinct):
    out=dict.fromkeys(NUMERIC_KEYS,0)
    peers=set();rsp_peers=set();peer_capped=False;resp_capped=False
    for p in records:
        size=p['wire_bytes'];direct=p['direction'];proto=p['proto'];flags=p['tcp_flags']
        out['packets']+=1;out['bytes']+=size
        out['incoming_packets' if direct=='in' else 'outgoing_packets']+=1
        out['incoming_bytes' if direct=='in' else 'outgoing_bytes']+=size
        if p['peer'] not in peers:
            if len(peers)<max_distinct:peers.add(p['peer'])
            else:peer_capped=True
        if not p.get('l4_ports_observed',True) and proto in ('tcp','udp'):
            out['missing_l4_port_packets']+=1
        if p.get('snaplen_truncated',False):out['snaplen_truncated_packets']+=1
        if proto=='icmp':out['icmp_packets']+=1
        if proto=='icmpv6':out['icmpv6_packets']+=1
        if proto=='gre':out['gre_packets']+=1
        if proto=='esp':out['esp_packets']+=1
        if proto=='ipfrag':out['fragment_packets']+=1
        if proto=='tcp':
            if flags&2 and not flags&16:out['tcp_syn']+=1
            if flags&2 and flags&16:out['tcp_synack']+=1
            if flags&16 and not flags&2 and not flags&4 and not flags&1:out['tcp_ack_only']+=1
            if flags&4:out['tcp_rst']+=1
            if flags&1:out['tcp_fin']+=1
        if proto=='udp':
            out['udp_incoming_packets' if direct=='in' else 'udp_outgoing_packets']+=1
            # A source-port hint is not confirmation of reflection.
            if direct=='in' and p['remote_port'] in KNOWN_UDP_RESPONSE_PORTS:
                out['udp_incoming_service_port_hints']+=1
                out['udp_incoming_service_hint_bytes']+=size
                if p['peer'] not in rsp_peers:
                    if len(rsp_peers)<max_distinct:rsp_peers.add(p['peer'])
                    else:resp_capped=True
    out['unique_peers_at_least']=len(peers)
    out['unique_response_port_peers_at_least']=len(rsp_peers)
    out['unique_peers_capped']=peer_capped
    out['unique_response_peers_capped']=resp_capped
    return out


def label_tick(t,ranges,scope,port):
    # Tick [t,t+1) must be fully covered by one independently reviewed label
    # interval before it can have a supervised target. Partial time coverage
    # stays unknown. This keeps boundary ambiguity out of training.
    overlapping=[r for r in ranges if r[0]<t+1 and r[1]>t]
    if len(overlapping)!=1:return 'unknown',[]
    start,end,kind,ids,ports=overlapping[0]
    if start>t or end<t+1:return 'unknown',[]
    # Host-wide evidence may be labeled by a reviewed incident timeline.
    # Individual services require explicit reviewed scope membership.
    if kind=='attack' and scope=='service' and port not in ports:
        return 'unknown',[]
    return kind,list(ids) if kind=='attack' else []


def make_rows(facts,ranges,watermark,max_distinct,include_host_only=False):
    if not facts:return []
    begin=math.floor(min(p['ts'] for p in facts))
    end=math.floor(max(p['ts'] for p in facts))
    # Bounded initial corpus converter: files with long idle periods should be
    # segmented by independently labeled episodes, not padded for hours.
    if end-begin>36000:raise ValueError('Episode exceeds 10 h: segment with provenance')
    # Each record is eligible once its second can be finalized. Avoid accidental
    # future-label leakage: only facts with ts < tick_end and arrival <= tick_end+w.
    scopes=sorted({(p['host'],p['proto'],p['service_port']) for p in facts})
    hosts=sorted({p['host'] for p in facts})
    scope_keys=[('host',h,None,None) for h in hosts]
    if not include_host_only:scope_keys += [('service',h,proto,port) for h,proto,port in scopes]
    if len(scope_keys)>128:raise ValueError('Reference scope bound exceeded (128): shard/aggregate before processing')
    if end-begin>3600:raise ValueError('Reference episode tick bound exceeded (3600): shard episode')
    # Time aggregation deliberately explicit for reproducible reference semantics.
    # C11 production must use ring buckets + incremental rollups, not these scans.
    by_tick=collections.defaultdict(list)
    for p in facts:by_tick[math.floor(p['ts'])].append(p)
    result=[]
    for tick in range(begin,end+1):
        for scope_index,(scope,host,proto,port) in enumerate(scope_keys):
            lbl,vec=label_tick(tick,ranges,scope,port)
            for span in ROLLUPS:
                rec=[]
                for sec in range(max(begin,tick-span+1),tick+1):
                    for p in by_tick.get(sec,()):
                        if p['host']!=host:continue
                        if scope=='service' and (p['proto'],p['service_port'])!=(proto,port):continue
                        if p['arrival'] is not None and p['arrival']>sec+1+watermark:continue
                        if p['arrival'] is not None and p['arrival']>tick+1+watermark:continue
                        rec.append(p)
                if not rec and span!=1:continue # sparse higher-resolution output
                result.append({'tick_end':tick+1,'finalization_deadline':tick+1+watermark,
                               'watermark_s':watermark,'lookback_s':span,
                               'scope':scope,'ephemeral_scope_id':scope_index,'scope_key':('protected_host' if scope=='host' else f'{proto}/{port}'),
                               'features':summary(rec,max_distinct),'label_at_tick':lbl,'vectors_at_tick':vec})
    return result


def build(facts_path,manifest_path,out_dir,pcap_path=None,include_services=True,max_facts=MAX_FACTS,max_distinct=4096):
    out_dir=Path(out_dir);out_dir.mkdir(parents=True,exist_ok=True)
    m=json.loads(Path(manifest_path).read_text());hosts,ranges=validate_episode(m)
    if pcap_path:
        if digest_file(pcap_path)!=m['pcap_sha256']:raise ValueError('PCAP SHA mismatch')
        pcap_verified=True
    else:pcap_verified=False
    facts_sha=digest_file(facts_path)
    facts,missing_arrivals,errors=read_facts(facts_path,hosts,max_facts)
    if missing_arrivals and any(p['arrival'] is not None for p in facts):
        raise ValueError('Mixed known/missing arrival timestamps')
    if missing_arrivals:
        # Pure offline event-time extraction. Watermarks are not meaningful.
        modes=(0,)
        mode_name='event_time_only'
    else:
        modes=WATERMARKS
        mode_name='paired_real_arrivals'
    counts={}
    base_tick=math.floor(min((p['ts'] for p in facts),default=0))
    for w in modes:
        rows=make_rows(facts,ranges,w,max_distinct,not include_services)
        suffix='event_time_only' if w==0 else f'watermark_{w}s'
        feature_path=out_dir/f'features_{suffix}.jsonl'
        target_path=out_dir/f'targets_{suffix}.jsonl'
        with open(feature_path,'w') as fo,open(target_path,'w') as ta:
            for idx,row in enumerate(rows):
                # Training features NEVER contain vector IDs or attack labels.
                ident={'episode_id':m['episode_id'],'capture_group_id':m['capture_group_id'],
                       'tick_end':row['tick_end'],'ephemeral_scope_id':row['ephemeral_scope_id'],
                       'lookback_s':row['lookback_s'],'watermark_s':row['watermark_s']}
                # Restrict model-input keys to an explicit allowlist. Absolute
                # event dates, capture IDs, labels, splits and source IPs cannot
                # enter the network as accidental memorization channels.
                feat={'row_index':idx,'relative_tick_end_s':row['tick_end']-base_tick,
                      'relative_finalization_s':row['finalization_deadline']-base_tick,
                      'watermark_s':row['watermark_s'],'lookback_s':row['lookback_s'],
                      'scope':row['scope'],'scope_key':row['scope_key'],
                      'ephemeral_scope_id':row['ephemeral_scope_id'],
                      'arrival_observed':not missing_arrivals,'features':row['features']}
                target={**ident,'row_index':idx,'split':m['split'],
                        'label_at_tick':row['label_at_tick'],
                        'vectors_at_tick':row['vectors_at_tick']}
                fo.write(json.dumps(feat,separators=(',',':'),sort_keys=True)+'\n')
                ta.write(json.dumps(target,separators=(',',':'),sort_keys=True)+'\n')
        counts[feature_path.name]=len(rows)
        counts[target_path.name]=len(rows)
    # This report contains only episode metadata and counts; not source IPs.
    report={'episode_id':m['episode_id'],'capture_group_id':m['capture_group_id'],
            'split':m['split'],'fact_sha256':facts_sha,'pcap_sha256_claimed':m['pcap_sha256'],
            'pcap_digest_verified':pcap_verified,'sensor_vantage':m['sensor_vantage'],
            'label_method':m['label_method'],'label_source':m['label_source'],
            'arrival_mode':mode_name,'packet_facts_in_scope':len(facts),
            'arrival_delay_statistics':({str(w)+'s':{
                'late_packets':sum(1 for p in facts if p['arrival'] is not None and p['arrival']>math.floor(p['ts'])+1+w),
                'in_scope_packets':len(facts)} for w in WATERMARKS} if not missing_arrivals else None),
            'quality_counters':dict(errors),'rows_by_output':counts,
            'train_eligible':pcap_verified and m['label_method']!='unverified_scenario' and any(r[2]!='unknown' for r in ranges)
                 and bool(m.get('reviewer_id')) and len(m.get('label_document_sha256',''))==64,
            'remarks':'Admitted only after digest verification and independent reviewer signoff. No SSM trained.'}
    (out_dir/'admission_report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def validate_split_registry(paths):
    seen={}; fprints={}
    for x in paths:
        m=json.loads(Path(x).read_text());validate_episode(m)
        key=m['capture_group_id'];split=m['split'];fp=m['pcap_sha256']
        if key in seen and seen[key]!=split:raise ValueError(f'Split leakage: {key}')
        if fp in fprints and fprints[fp]!=split:raise ValueError(f'PCAP duplicate across splits: {fp}')
        seen[key]=split;fprints[fp]=split
    return {'groups':len(seen),'unique_pcaps':len(fprints),'split_leakage':False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--facts');p.add_argument('--manifest');p.add_argument('--out')
    p.add_argument('--pcap',help='Optional original PCAP; required for train admission')
    p.add_argument('--host-only',action='store_true')
    p.add_argument('--max-facts',type=int,default=MAX_FACTS)
    p.add_argument('--max-distinct',type=int,default=4096)
    p.add_argument('--validate-manifests',nargs='+')
    a=p.parse_args()
    if a.validate_manifests:res=validate_split_registry(a.validate_manifests)
    else:
        if not a.facts or not a.manifest or not a.out: p.error('--facts, --manifest and --out are required')
        if a.max_facts<1 or a.max_distinct<1:p.error('Bounds must be positive')
        res=build(a.facts,a.manifest,a.out,a.pcap,not a.host_only,a.max_facts,a.max_distinct)
    print(json.dumps(res,indent=2,sort_keys=True))

if __name__=='__main__':main()
