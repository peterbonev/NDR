#!/usr/bin/env python3
"""Compare HF-X service-key alerts against independently expert-labeled PCAP packets.
Strict labels: only Benign/Malicious are scored; Background, ambiguous/unmatched
or missing-truth service windows are excluded (never silently benign).
"""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path

WINDOWS=(1,5,60)

def classify(label):
    value=label.strip().lower()
    if value == 'benign': return 0
    if value == 'malicious': return 1
    return None

def load_labels(path, max_flows=500000):
    index=defaultdict(list); counts=Counter()
    fields=None
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            if line.startswith('#fields'):
                fields=line.split()[1:]
                continue
            if line.startswith('#'): continue
            if fields is None: raise ValueError('Missing #fields in Zeek label log')
            vals=line.split('\t') if '\t' in line else line.split()
            if len(vals) != len(fields):
                counts['malformed_flow_lines']+=1
                continue
            d=dict(zip(fields,vals))
            try:
                proto=d['proto'].lower()
                if proto not in ('tcp', 'udp'):
                    counts['unsupported_flow_protocol'] += 1;continue
                ports=(int(d['id.orig_p']),int(d['id.resp_p']))
                ts=float(d['ts']); dur=max(0.,float(d['duration'])) if d.get('duration') not in ('', '-', None) else 0.
                if not math.isfinite(ts) or not math.isfinite(dur): raise ValueError('nonfinite')
                lab=classify(d.get('label',''))
                detail=d.get('detailed-label',d.get('detailed_label','-'))
                record=(ts,ts+dur,lab,detail,d.get('uid',''),counts['readable_flows'],ports[1],d['id.resp_h'])
                key=(d['id.orig_h'],ports[0],d['id.resp_h'],ports[1],proto)
                rev=(d['id.resp_h'],ports[1],d['id.orig_h'],ports[0],proto)
                index[key].append(record)
                if key != rev: index[rev].append(record)
                counts['readable_flows']+=1
            except (KeyError,ValueError):
                counts['malformed_flow_lines']+=1;continue
            if counts['readable_flows'] > max_flows:
                raise ValueError(f'Pilot memory bound exceeded {max_flows} flows; partition or stream for full corpus')
    if not counts['readable_flows']: raise ValueError('No usable flow records; aborting')
    for key,items in list(index.items()):
        items.sort(key=lambda a:a[0])
        starts=[v[0] for v in items]
        prefix_max=[]; mx=float('-inf')
        for v in items:
            mx=max(mx,v[1]);prefix_max.append(mx)
        index[key]=(starts,items,prefix_max)
    return index,dict(counts)

def lookup(index,p,slack=0.005):
    key=(p['src_ip'],int(p['src_port']),p['dst_ip'],int(p['dst_port']),p['proto'].lower())
    arr=index.get(key)
    if arr is None: return None,'unmatched','',None
    starts,items,prefix=arr
    t=float(p['ts'])
    i=bisect.bisect_right(starts,t+slack)-1
    matches=[]
    while i>=0 and prefix[i]>=t-slack:
        v=items[i]
        if v[0]-slack<=t<=v[1]+slack: matches.append(v)
        i-=1
    if len(matches)!=1: return None,'ambiguous' if matches else 'unmatched','',None
    if matches[0][2] is None: return None,'background',matches[0][3],matches[0][6]
    return matches[0][2],'matched',matches[0][3],matches[0][6]

def service_key(p,host,responder_port=None):
    # Scorer-only attribution. Zeek/Argus independently identifies the session responder.
    # The HF-X detector NEVER receives flow labels or the responder port from ground truth.
    src=p['src_ip']==host; dst=p['dst_ip']==host
    if src==dst: return None
    if responder_port is None: return None  # unresolved role: quarantine host window
    return (host,p['proto'].lower(),int(responder_port))

def read_alerts(path,host):
    alerts=[]; n=0
    with open(path,encoding='utf8') as f:
        for line in f:
            if not line.strip():continue
            d=json.loads(line)
            n+=1
            if d['host_ip']!=host: raise ValueError(f'Alert host mismatch at line {n}')
            if not math.isfinite(float(d['ts'])):raise ValueError('Non-finite alert time')
            scope=d.get('scope','service')
            if scope=='host':
                key=(host,)
            elif scope=='service':
                if d['proto'].lower() not in ('tcp','udp'):raise ValueError('Invalid alert protocol')
                port=int(d['service_port'])
                if port<0 or port>65535:raise ValueError('Bad port')
                key=(host,d['proto'].lower(),port)
            else:raise ValueError('Invalid alert scope')
            alerts.append((float(d['ts']),key,d.get('reason','unspecified')))
    return alerts

def stats_for_window(observations,alerts,width,duration_hours=None,scope='service'):
    if scope=='host':
        alert_bins={(math.floor(ts/width),(key[0],)) for ts,key,_ in alerts}
    else:
        alert_bins={(math.floor(ts/width),key) for ts,key,_ in alerts if len(key)==3}
    alert_reasons=defaultdict(set)
    alert_times=defaultdict(list)
    for ts,key,reason in alerts:
        if scope=='service' and len(key)!=3: continue
        if scope=='host': key=(key[0],)
        alert_reasons[(math.floor(ts/width),key)].add(reason)
        alert_times[(math.floor(ts/width),key)].append(ts)
    rows={}; orphan_alerts=len(alert_bins)
    for ident,obs in observations[width].items():
        if ident in alert_bins:orphan_alerts-=1
        if obs['unknown'] or not obs['known']: continue
        y=1 if obs['positive'] else 0
        candidates=alert_times.get(ident,[])
        pred=int(any(t>=obs['first_mal_ts']-1e-9 for t in candidates)) if y else int(bool(candidates))
        rows[ident]=(y,pred,obs)
    c=Counter()
    for y,pred,_ in rows.values():
        c['TP' if y and pred else 'FN' if y else 'FP' if pred else 'TN']+=1
    tp,fp,fn,tn=(c.get(t,0) for t in ('TP','FP','FN','TN'))
    div=lambda a,b: round(a/b,8) if b else None
    first_alert_latencies=[]
    for ident,(label,pred,obs) in rows.items():
        if label and pred:
            possible=[ts-obs['first_mal_ts'] for ts in alert_times.get(ident,[]) if ts>=obs['first_mal_ts']-1e-9]
            if possible:first_alert_latencies.append(min(possible))
    missed=defaultdict(lambda:{'count':0,'packets':0,'bytes':0})
    false_positives=defaultdict(lambda:{'count':0,'packets':0,'bytes':0})
    for (b,key),(label,pred,obs) in rows.items():
        if label and not pred:
            for detail in obs['details']:
                item=missed[(detail,key[1],key[2])] if scope=='service' else missed[(detail,'all',0)]
                item['count']+=1;item['packets']+=obs['packets'];item['bytes']+=obs['bytes']
        if not label and pred:
            reason='|'.join(sorted(alert_reasons.get((b,key),{'unspecified'})))
            fpkey=(key[1],key[2],reason) if scope=='service' else ('all',0,reason)
            item=false_positives[fpkey]
            item['count']+=1;item['packets']+=obs['packets'];item['bytes']+=obs['bytes']
    top=[{'detailed_label':k[0],'proto':k[1],'service_port':k[2],**v} for k,v in sorted(missed.items(),key=lambda e:-e[1]['count'])[:25]]
    fp_top=[{'proto':k[0],'service_port':k[1],'alert_reason':k[2],**v} for k,v in sorted(false_positives.items(),key=lambda e:-e[1]['count'])[:25]]
    return {'seconds':width,'TP':tp,'FP':fp,'FN':fn,'TN':tn,
            'recall':div(tp,tp+fn),'precision':div(tp,tp+fp),'fpr':div(fp,fp+tn),
            'false_positive_windows_per_benign_hour':div(fp,duration_hours) if duration_hours else None,
            'median_same_window_alert_delay_seconds':(round(sorted(first_alert_latencies)[len(first_alert_latencies)//2],6) if first_alert_latencies else None),
            'scored_windows':len(rows),'unknown_excluded_windows':sum(bool(o['unknown']) for o in observations[width].values()),
            'orphan_alert_windows':orphan_alerts,'fn_pattern_candidates':top,
            'fp_pattern_candidates':fp_top}

def file_hash(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024), b''):h.update(b)
    return h.hexdigest()

def evaluate(packets_path,labels_path,alerts_path,host,scenario_type,pcap_stats=None,
             capture_id=None,device=None,family=None):
    if scenario_type not in ('benign','malware'):raise ValueError('Invalid scenario type')
    idx,flow_counts=load_labels(labels_path)
    alerts=read_alerts(alerts_path,host)
    summary=Counter();observations={w:{} for w in WINDOWS};host_observations={w:{} for w in WINDOWS}
    first=float('inf');last=float('-inf')
    unresolved_by_width={w:set() for w in WINDOWS}
    with open(packets_path,encoding='utf8') as f:
        for line in f:
            if not line.strip():continue
            p=json.loads(line);ts=float(p['ts'])
            if not math.isfinite(ts): raise ValueError('Bad packet time')
            first=min(first,ts);last=max(last,ts)
            summary['parsed_packets']+=1
            if (p['src_ip']==host)==(p['dst_ip']==host):
                summary['unrelated_or_local_packets']+=1;continue
            label,status,detail,responder_port=lookup(idx,p)
            summary['join_'+status]+=1
            key=service_key(p,host,responder_port)
            for w in WINDOWS:
                b=math.floor(ts/w)
                if key is None:
                    unresolved_by_width[w].add(b)
                views=[(host_observations,(b,(host,)))]
                if key is not None: views.append((observations,(b,key)))
                for view,ident in views:
                    obs=view[w].setdefault(ident,{'known':0,'positive':0,'unknown':0,'packets':0,'bytes':0,'details':set(),'first_mal_ts':float('inf')})
                    obs['packets']+=1;obs['bytes']+=int(p.get('wire_bytes',0))
                    if label is None:obs['unknown']+=1
                    else:
                        obs['known']+=1
                        if label:
                            obs['positive']+=1;obs['details'].add(detail)
                            obs['first_mal_ts']=min(obs['first_mal_ts'],ts)
    # A packet without a unique responder match is not a negative. Its presence
    # invalidates any service verdict sharing the same time bin, unless independently
    # reconciled later. This prevents unmatched flows leaking into scored negatives.
    for w in WINDOWS:
        invalid_bins=unresolved_by_width[w]
        for (bin_id,_),obs in observations[w].items():
            if bin_id in invalid_bins:
                obs['unknown']+=1
        summary[f'service_unresolved_windows_{w}s']=len(invalid_bins)
    # A capture with only unmatched service roles is NOT a valid service benchmark.
    if not summary['parsed_packets']: raise ValueError('No parsed packets')
    capture_hours=(last-first)/3600 if last>first else 0.
    benign_duration_hours=capture_hours if scenario_type=='benign' else None
    result={'qualification':'REAL_INPUTS_REQUIRED','scenario_type':scenario_type,'host_ip':host,
            'capture_id':capture_id,'device':device,'malware_family':family,
            'join_summary':dict(summary),'flow_counts':flow_counts,
            'packet_capture_hours':capture_hours,
            'label_match_rate':round(summary['join_matched']/max(1,summary['parsed_packets']-summary['unrelated_or_local_packets']),6),
            'alert_count':len(alerts),
            'metrics':{str(w):stats_for_window(observations,alerts,w,benign_duration_hours) for w in WINDOWS},
            'host_metrics':{str(w):stats_for_window(host_observations,alerts,w,benign_duration_hours,'host') for w in WINDOWS},
            'sha256':{key:file_hash(path) for key,path in
                      [('packets',packets_path),('labels',labels_path),('alerts',alerts_path)]}}
    if pcap_stats:
        result['pcap_decode_counters']=json.loads(Path(pcap_stats).read_text())
    # Scoring quality must be reviewed separately from detector performance.
    matched=summary['join_matched']
    eligible=summary['parsed_packets']-summary['unrelated_or_local_packets']
    if eligible and matched/eligible>=0.95 and all(x['scored_windows'] for x in result['metrics'].values()) and all(x['scored_windows'] for x in result['host_metrics'].values()):
        result['qualification']='ALIGNMENT_CANDIDATE_REVIEW_REQUIRED'
    else:result['qualification']='INSUFFICIENT_TRUTH_COVERAGE'
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for a in ('packets','labels','alerts','host','scenario-type','output'):
        ap.add_argument('--'+a,required=True)
    ap.add_argument('--pcap-stats')
    ap.add_argument('--capture-id');ap.add_argument('--device');ap.add_argument('--family')
    a=ap.parse_args()
    data=evaluate(a.packets,a.labels,a.alerts,a.host,a.scenario_type,a.pcap_stats,
                  a.capture_id,a.device,a.family)
    Path(a.output).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print('Wrote',a.output,'qualification=',data['qualification'])

if __name__=='__main__':main()
