#!/usr/bin/env python3
"""V10-E3 blind attack-service graph reconstruction; evidence, NOT an NDR.

Consumes offline packet JSONL. Reconstructs a TCP responder from SYN (no ACK)
and infers a UDP responder from the first observed packet. Midstream TCP packets
remain host-only until a SYN is observed. Remote IPs exist only in bounded RAM
sets for cardinality; they are deliberately not serialized.

No payload reassembly, no OS network use, no neural model, no TP/FP estimates.
Candidate selectors are retrospective research filters, not detector alerts.
"""
import argparse
from collections import Counter
import hashlib
import ipaddress
import json
import math
from pathlib import Path

WINDOWS=(1,5,60)


def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(1<<20),b''):h.update(block)
    return h.hexdigest()


def endpoint(addr,port):
    return (str(ipaddress.ip_address(addr)),int(port))


def flow_key(p):
    a=endpoint(p['src_ip'],p['src_port']); b=endpoint(p['dst_ip'],p['dst_port'])
    return (p['proto'].lower(),*sorted((a,b)))


def new_stats():
    return {'packets':0,'bytes':0,'incoming_packets':0,'outgoing_packets':0,
            'incoming_bytes':0,'outgoing_bytes':0,'syn_no_ack':0,'rst':0,
            'src_ports':set(),'dst_ports':set(),'peers':set(),
            'peers_capped':False,'src_ports_capped':False,'dst_ports_capped':False}


def track(rec,kind,value,max_distinct):
    s=rec[kind]
    if value not in s:
        if len(s)<max_distinct:s.add(value)
        else:rec[kind+'_capped']=True


def finish(rec):
    out={k:v for k,v in rec.items() if k not in ('src_ports','dst_ports','peers')}
    out.update({'distinct_remote_peers_at_least':len(rec['peers']),
                'distinct_source_ports_at_least':len(rec['src_ports']),
                'distinct_destination_ports_at_least':len(rec['dst_ports'])})
    return out


def take(rec,p,direction,remote,max_distinct):
    size=int(p.get('wire_bytes',0)); flags=int(p.get('tcp_flags',0))
    if size<0 or not 0<=flags<=255:raise ValueError('Invalid packet metadata')
    rec['packets']+=1;rec['bytes']+=size
    rec[direction+'_packets']+=1;rec[direction+'_bytes']+=size
    rec['syn_no_ack']+=bool(flags&2 and not flags&16)
    rec['rst']+=bool(flags&4)
    track(rec,'peers',remote,max_distinct)
    track(rec,'src_ports',int(p['src_port']),max_distinct)
    track(rec,'dst_ports',int(p['dst_port']),max_distinct)


def candidates_for(rec,scope):
    """Retrospective triage selectors. Not ground truth and NOT production alerts."""
    cats=[]
    if scope=='host' and rec['distinct_destination_ports_at_least']>=16:
        cats.append('CANDIDATE_PORT_FANOUT')
    if rec['syn_no_ack']>=20 and rec['rst']>=10:
        cats.append('CANDIDATE_SYN_RST_STORM')
    if scope=='service' and rec['distinct_remote_peers_at_least']>=16 and rec['incoming_packets']>=40:
        cats.append('CANDIDATE_MULTI_PEER_SERVICE_PRESSURE')
    if rec['outgoing_bytes']>=100000 and rec['outgoing_bytes']>=10*max(rec['incoming_bytes'],1):
        cats.append('CANDIDATE_OUTBOUND_BYTE_ASYMMETRY')
    return cats


def reconstruct(packets,host,alerts=None,max_flows=500000,max_windows=500000,max_distinct=4096,top=30):
    host=str(ipaddress.ip_address(host))
    if not 1<=top<=1000 or min(max_flows,max_windows,max_distinct)<1:
        raise ValueError('Invalid bounds')
    flows={}; host_bins={w:{} for w in WINDOWS}; svc_bins={w:{} for w in WINDOWS}
    count=Counter(); first=math.inf; last=-math.inf
    with open(packets,encoding='utf8') as f:
        for lineno,line in enumerate(f,1):
            if not line.strip():continue
            p=json.loads(line);ts=float(p['ts'])
            if not math.isfinite(ts):raise ValueError(f'Bad time line {lineno}')
            if p['proto'].lower() not in ('tcp','udp'):raise ValueError('Unexpected protocol')
            src=str(ipaddress.ip_address(p['src_ip']));dst=str(ipaddress.ip_address(p['dst_ip']))
            if (src==host)==(dst==host):
                count['unrelated_or_local']+=1;continue
            first=min(first,ts);last=max(last,ts)
            count['relevant_packets']+=1
            direction='outgoing' if src==host else 'incoming'
            remote=dst if src==host else src
            key=flow_key(p)
            flow=flows.get(key)
            if flow is None:
                if len(flows)>=max_flows:raise ValueError('Flow count bound exceeded: shard input')
                flow={'responder':None,'confidence':'unresolved'}
                flows[key]=flow
            flags=int(p.get('tcp_flags',0))
            if flow['responder'] is None:
                if p['proto'].lower()=='udp':
                    flow['responder']=endpoint(dst,p['dst_port'])
                    flow['confidence']='first_observed_udp'
                elif flags&2 and not flags&16:
                    flow['responder']=endpoint(dst,p['dst_port'])
                    flow['confidence']='syn_observed'
            responder=flow['responder']
            service=None
            if responder is None:
                count['unresolved_tcp_packets']+=1
            else:
                group='local_service' if responder[0]==host else 'external_service'
                service=(group,p['proto'].lower(),responder[1])
                count['service_attributed_packets']+=1
                count['attribution_'+flow['confidence']]+=1
            for w in WINDOWS:
                b=math.floor(ts/w)
                hbins=host_bins[w]
                if b not in hbins:
                    if len(hbins)>=max_windows:raise ValueError('Host bin bound exceeded')
                    hbins[b]=new_stats()
                take(hbins[b],p,direction,remote,max_distinct)
                if service is not None:
                    sbins=svc_bins[w];id=(b,service)
                    if id not in sbins:
                        if len(sbins)>=max_windows:raise ValueError('Service bin bound exceeded')
                        sbins[id]=new_stats()
                    take(sbins[id],p,direction,remote,max_distinct)
    if not count['relevant_packets']:raise ValueError('No packets for requested host')
    overlays={w:{'host':{},'service':{}} for w in WINDOWS}
    if alerts:
        with open(alerts,encoding='utf8') as f:
            for lineno,line in enumerate(f,1):
                if not line.strip():continue
                d=json.loads(line)
                if str(ipaddress.ip_address(d['host_ip']))!=host:
                    raise ValueError(f'Alert target mismatch line {lineno}')
                ts=float(d['ts']);scope=d.get('scope','service')
                if not math.isfinite(ts) or scope not in ('host','service'):
                    raise ValueError('Bad alert timestamp/scope')
                if scope=='service':
                    # Existing V10 contract has no local/external role field.
                    # Apply to both service-role graphs but DO NOT count as verified detection.
                    proto=d['proto'].lower();port=int(d['service_port'])
                    if proto not in ('tcp','udp') or not 0<=port<=65535:raise ValueError('Bad alert service')
                    ids=[('local_service',proto,port),('external_service',proto,port)]
                else:ids=[None]
                for w in WINDOWS:
                    ix=math.floor(ts/w)
                    for id in ids:
                        typ='host' if scope=='host' else 'service'
                        field=(ix,id) if id else ix
                        overlays[w][typ][field]=overlays[w][typ].get(field,0)+1
    out={'version':'V10-E3','mode':'BLIND_DESCRIPTIVE_EVIDENCE','label_status':'UNLABELED',
         'not_an_alert_engine':True,'not_detection_accuracy':True,
         'protected_host':host,'capture_start_epoch':first,'capture_end_epoch':last,
         'sha256':{'packets':sha256(packets),**({'alerts':sha256(alerts)} if alerts else {})},
         'counts':dict(count),'flow_count':len(flows),'windows':{}}
    for w in WINDOWS:
        section={'duration_s':w,'active_host_windows':len(host_bins[w]),
                 'active_service_windows':len(svc_bins[w]),'candidates':[],
                 'top_services_by_packets':[]}
        for b,rec in host_bins[w].items():
            summary=finish(rec)
            cats=candidates_for(summary,'host')
            if cats:
                section['candidates'].append({'window_start_epoch':b*w,'scope':'host',
                    'candidate_types':cats,'evidence':summary,
                    'same_window_host_alerts':overlays[w]['host'].get(b,0) if alerts else None})
        svc_rank=[]
        for (b,service),rec in svc_bins[w].items():
            summary=finish(rec)
            cats=candidates_for(summary,'service')
            desc={'window_start_epoch':b*w,'scope':'service',
                  'service_role':service[0],'proto':service[1],
                  'service_port':service[2],'evidence':summary,
                  'same_window_service_alerts':overlays[w]['service'].get((b,service),0) if alerts else None,
                  'same_window_host_alerts':overlays[w]['host'].get(b,0) if alerts else None}
            if cats:section['candidates'].append({**desc,'candidate_types':cats})
            svc_rank.append(desc)
        section['candidate_count_total']=len(section['candidates'])
        section['candidates']=sorted(section['candidates'],key=lambda d:(-d['evidence']['packets'],d['window_start_epoch']))[:top]
        section['top_services_by_packets']=sorted(svc_rank,key=lambda d:(-d['evidence']['packets'],d['window_start_epoch']))[:top]
        out['windows'][str(w)]=section
    return out


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('packets','host','output'):ap.add_argument('--'+name,required=True)
    ap.add_argument('--alerts');ap.add_argument('--max-flows',type=int,default=500000)
    ap.add_argument('--max-windows',type=int,default=500000)
    ap.add_argument('--max-distinct',type=int,default=4096)
    ap.add_argument('--top',type=int,default=30)
    a=ap.parse_args()
    data=reconstruct(a.packets,a.host,a.alerts,a.max_flows,a.max_windows,a.max_distinct,a.top)
    Path(a.output).parent.mkdir(parents=True,exist_ok=True)
    Path(a.output).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'output':a.output,'counts':data['counts'],'candidates':{k:v['candidate_count_total'] for k,v in data['windows'].items()}}))

if __name__=='__main__':main()
