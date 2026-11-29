#!/usr/bin/env python3
"""Offline attack-traffic triage over packet facts; no ground truth, no TP/FP metrics.

Inputs from pcap_facts.py and optional frozen HF-X JSONL alerts. Neither model
training nor alert generation occurs here. 1/5/60s windows are descriptive.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path

WINDOWS = (1, 5, 60)
DISTINCT_CAP = 4096
MAX_WINDOWS = 1000000


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def blank():
    return {'packets': 0, 'bytes': 0, 'incoming_packets': 0,
            'outgoing_packets': 0, 'incoming_bytes': 0, 'outgoing_bytes': 0,
            'syn': 0, 'rst': 0, 'syn_without_ack': 0,
            'services': set(), 'peers': set(),
            'services_capped': False, 'peers_capped': False}


def add_distinct(record, field, value):
    values = record[field]
    if value not in values:
        if len(values) < DISTINCT_CAP:
            values.add(value)
        else:
            record[field+'_capped'] = True


def analyze(packets, host, alerts=None, top=20):
    bins = {width: {} for width in WINDOWS}
    counts = Counter()
    first = float('inf'); last = -float('inf')
    with open(packets, encoding='utf8') as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip(): continue
            p = json.loads(line)
            ts = float(p['ts'])
            if not math.isfinite(ts): raise ValueError(f'Invalid packet timestamp at {lineno}')
            first = min(first, ts); last = max(last, ts)
            src = p['src_ip'] == host; dst = p['dst_ip'] == host
            if src == dst:
                counts['unrelated_or_local'] += 1
                continue
            counts['relevant_packets'] += 1
            direction = 'outgoing' if src else 'incoming'
            remote = p['dst_ip'] if src else p['src_ip']
            # Destination ports reveal inbound scans and outbound attempted services.
            # Response traffic may add ephemeral ports: this is NOT a validated service identity.
            service = (p['proto'].lower(), int(p['dst_port']))
            flags = int(p.get('tcp_flags', 0))
            size = int(p.get('wire_bytes', 0))
            for width in WINDOWS:
                ident = math.floor(ts/width)
                b = bins[width]
                if ident not in b:
                    if len(b) >= MAX_WINDOWS:
                        raise ValueError('Window bound exceeded: shard the input by time')
                    b[ident] = blank()
                rec = b[ident]
                rec['packets'] += 1
                rec['bytes'] += size
                rec[direction+'_packets'] += 1
                rec[direction+'_bytes'] += size
                rec['syn'] += bool(flags & 0x02)
                rec['rst'] += bool(flags & 0x04)
                rec['syn_without_ack'] += bool(flags & 0x02 and not flags & 0x10)
                add_distinct(rec, 'services', service)
                add_distinct(rec, 'peers', remote)
    if not counts['relevant_packets']:
        raise ValueError('No packets involving the requested protected host')
    alert_times = []
    if alerts:
        with open(alerts, encoding='utf8') as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip(): continue
                a = json.loads(line)
                if a.get('host_ip') != host:
                    raise ValueError(f'Unexpected alert host on line {lineno}')
                ts = float(a['ts'])
                if not math.isfinite(ts): raise ValueError('Invalid alert timestamp')
                alert_times.append(ts)
    out = {'mode': 'UNLABELED_DESCRIPTIVE_ONLY', 'ground_truth': 'NONE',
           'capture_host': host, 'packet_total_relevant': counts['relevant_packets'],
           'packets_not_involving_host': counts['unrelated_or_local'],
           'capture_start_epoch': first, 'capture_end_epoch': last,
           'alert_count': len(alert_times),
           'sha256': {'packets':sha256(packets), **({'alerts':sha256(alerts)} if alerts else {})},
           'windows': {}}
    for width in WINDOWS:
        alerts_per_window = Counter(math.floor(ts/width) for ts in alert_times)
        rows = []
        for b, rec in bins[width].items():
            row = {k: v for k, v in rec.items() if k not in ('services','peers')}
            row.update({'window_start_epoch': b * width,
                        'distinct_destination_ports_at_least': len(rec['services']),
                        'distinct_remote_ips_at_least': len(rec['peers']),
                        'alert_count': alerts_per_window.get(b,0)})
            rows.append(row)
        out['windows'][str(width)] = {
            'active_windows': len(rows),
            'window_width_seconds': width,
            'max_packets_in_active_window': max(r['packets'] for r in rows),
            'max_distinct_destination_ports_at_least': max(r['distinct_destination_ports_at_least'] for r in rows),
            'top_by_packet_volume': sorted(rows, key=lambda r:(-r['packets'],r['window_start_epoch']))[:top],
            'top_by_port_fanout': sorted(rows, key=lambda r:(-r['distinct_destination_ports_at_least'],-r['packets'],r['window_start_epoch']))[:top],
            'alerts_outside_active_windows':sum(n for b,n in alerts_per_window.items() if b not in bins[width])
        }
    # Deliberately do NOT emit recall, precision, FPR, TP, FP, FN or TN.
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--packets', required=True)
    ap.add_argument('--host', required=True)
    ap.add_argument('--alerts')
    ap.add_argument('--top', type=int, default=20)
    ap.add_argument('--output', required=True)
    a = ap.parse_args()
    if not 1 <= a.top <= 1000: ap.error('--top must be between 1 and 1000')
    result = analyze(a.packets, a.host, a.alerts, a.top)
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    Path(a.output).write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    print(f'Wrote {a.output} (UNLABELED_DESCRIPTIVE_ONLY)')

if __name__ == '__main__': main()
