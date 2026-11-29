#!/usr/bin/env python3
"""Stage-1 offline classic-PCAP facts for G01/G02/G04 (reference only).
Retains TCP, UDP, ICMP, ICMPv6, GRE, ESP, and nonfirst IP fragments as
protocol metadata, without parsing or executing payloads. PCAPNG fails closed.
Not a production C11 decoder. Requires independently reviewed labels.
"""
import argparse
import hashlib
import ipaddress
import json
import struct
import sys
from collections import Counter

MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1e-6), b'\xa1\xb2\xc3\xd4': ('>', 1e-6),
         b'\x4d\x3c\xb2\xa1': ('<', 1e-9), b'\xa1\xb2\x3c\x4d': ('>', 1e-9)}

class Skip(Exception): pass

def packet_tuple(data, linktype, include_tcp_payload=False):
    if linktype == 1:                 # Ethernet II
        if len(data) < 14: raise Skip('truncated_ethernet')
        ether_type = struct.unpack('!H', data[12:14])[0]
        off = 14
        for _ in range(4):
            if ether_type not in (0x8100, 0x88a8, 0x9100): break
            if len(data) < off+4: raise Skip('truncated_vlan')
            ether_type = struct.unpack('!H', data[off+2:off+4])[0]
            off += 4
        if ether_type == 0x0800: ver = 4
        elif ether_type == 0x86dd: ver = 6
        else: raise Skip('non_ip')
    elif linktype == 113:             # Linux cooked capture v1
        if len(data) < 16: raise Skip('truncated_sll')
        ether_type = struct.unpack('!H', data[14:16])[0]
        off = 16
        ver = {0x0800: 4, 0x86dd: 6}.get(ether_type)
        if not ver: raise Skip('non_ip')
    elif linktype == 276:             # Linux cooked capture v2
        if len(data) < 20: raise Skip('truncated_sll2')
        ether_type = struct.unpack('!H', data[:2])[0]
        off = 20
        ver = {0x0800: 4, 0x86dd: 6}.get(ether_type)
        if not ver: raise Skip('non_ip')
    elif linktype == 101:            # Raw IP
        off = 0
        if not data: raise Skip('truncated_ip')
        ver = data[0] >> 4
    else: raise Skip('unsupported_linktype')
    data = data[off:]
    if ver == 4:
        if len(data) < 20 or data[0] >> 4 != 4: raise Skip('truncated_ipv4')
        ihl = (data[0] & 15) * 4
        if ihl < 20 or len(data) < ihl: raise Skip('bad_ipv4_header')
        total_len=struct.unpack('!H',data[2:4])[0]
        if total_len < ihl: raise Skip('bad_ipv4_total_length')
        capture_truncated=len(data)<total_len
        data=data[:total_len]
        flags_off = struct.unpack('!H', data[6:8])[0]
        is_nonfirst_fragment=bool(flags_off & 0x1fff)
        protocol = data[9]
        src = str(ipaddress.IPv4Address(data[12:16])); dst = str(ipaddress.IPv4Address(data[16:20]))
        payload = data[ihl:]
    elif ver == 6:
        if len(data) < 40 or data[0] >> 4 != 6: raise Skip('truncated_ipv6')
        length=struct.unpack('!H',data[4:6])[0]
        if length==0:raise Skip('unsupported_ipv6_jumbogram')
        capture_truncated=len(data)<40+length
        data=data[:40+length]
        src = str(ipaddress.IPv6Address(data[8:24])); dst = str(ipaddress.IPv6Address(data[24:40]))
        protocol = data[6]
        is_nonfirst_fragment=False
        off = 40
        for _ in range(8):
            if protocol in (0, 43, 60):
                if len(data) < off+2: raise Skip('truncated_ipv6_extension')
                nxt, extlen = data[off], (data[off+1] + 1) * 8
            elif protocol == 44:
                if len(data) < off+8: raise Skip('truncated_ipv6_fragment')
                flags = struct.unpack('!H', data[off+2:off+4])[0]
                is_nonfirst_fragment=bool(flags & 0xfff8)
                nxt, extlen = data[off], 8
            elif protocol == 51: # AH
                if len(data) < off+2: raise Skip('truncated_ipv6_ah')
                nxt, extlen = data[off], (data[off+1]+2)*4
            else: break
            if extlen < 8 or len(data) < off+extlen: raise Skip('truncated_ipv6_extension')
            protocol, off = nxt, off+extlen
            if is_nonfirst_fragment:break
        payload = data[off:]
    else: raise Skip('non_ip')
    if is_nonfirst_fragment:
        return {'src_ip':src,'dst_ip':dst,'src_port':0,'dst_port':0,
                'proto':'ipfrag','ip_proto_num':protocol,'fragment_nonfirst':True,'ip_payload_truncated':capture_truncated,
                'l4_ports_observed':False,'tcp_flags':0}
    nontransport={1:'icmp',58:'icmpv6',47:'gre',50:'esp'}
    if protocol in nontransport:
        return {'src_ip':src,'dst_ip':dst,'src_port':0,'dst_port':0,
                'proto':nontransport[protocol],'ip_proto_num':protocol,
                'fragment_nonfirst':False,'ip_payload_truncated':capture_truncated,'l4_ports_observed':False,'tcp_flags':0}
    if protocol not in (6,17): raise Skip('unsupported_ip_protocol')
    if len(payload) < (20 if protocol == 6 else 8):
        return {'src_ip':src,'dst_ip':dst,'src_port':0,'dst_port':0,
                'proto':'tcp' if protocol==6 else 'udp','ip_proto_num':protocol,
                'tcp_flags':0,'l4_ports_observed':False,'ip_payload_truncated':True,
                'transport_truncated':True,'fragment_nonfirst':False}
    sport, dport = struct.unpack('!HH', payload[:4])
    flags = payload[13] if protocol == 6 else 0
    fact={'src_ip':src,'dst_ip':dst,'src_port':sport,'dst_port':dport,
          'proto':'tcp' if protocol==6 else 'udp','tcp_flags':flags,
          'ip_proto_num':protocol,'fragment_nonfirst':False,
          'ip_payload_truncated':capture_truncated,'l4_ports_observed':True}
    if protocol==6:
        header_len=(payload[12]>>4)*4
        if header_len<20 or len(payload)<header_len:raise Skip('bad_tcp_header_length')
        body=payload[header_len:]
        fact.update({'tcp_seq':struct.unpack('!I',payload[4:8])[0],
                     'tcp_ack':struct.unpack('!I',payload[8:12])[0],
                     'tcp_payload_len':len(body),
                     'tcp_payload_sha256':hashlib.sha256(body).hexdigest() if body else None})
        if include_tcp_payload:fact['__payload']=body
    return fact

def extract(path, output):
    counters = Counter()
    with open(path, 'rb') as f, open(output, 'w', encoding='utf8') as out:
        hdr = f.read(24)
        if len(hdr) != 24 or hdr[:4] not in MAGIC:
            raise ValueError('Unsupported capture: classic PCAP required (not PCAPNG)')
        endian, mult = MAGIC[hdr[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian+'HHiIII', hdr[4:24])
        if (major, minor) != (2, 4) or snaplen > 16_777_216:
            raise ValueError('Invalid PCAP header')
        linktype &= 0xffff
        if linktype not in (1, 101, 113, 276):
            raise ValueError(f'Unsupported data-link type {linktype}')
        while True:
            raw = f.read(16)
            if not raw: break
            if len(raw) != 16: raise ValueError('Truncated PCAP record header')
            seconds, fraction, captured, original = struct.unpack(endian+'IIII', raw)
            if captured > snaplen or captured > 16_777_216 or original < captured:
                raise ValueError('Impossible PCAP record length')
            pkt = f.read(captured)
            if len(pkt) != captured: raise ValueError('Truncated PCAP packet')
            counters['packets_total'] += 1
            try: fact = packet_tuple(pkt, linktype)
            except Skip as e:
                counters[str(e)] += 1
                continue
            fact.update({'ts': round(seconds + fraction * mult, 9), 'wire_bytes': original,
                         'cap_bytes': captured})
            out.write(json.dumps(fact, separators=(',', ':'))+'\n')
            counters['packets_parsed'] += 1
    return dict(counters)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pcap', required=True); p.add_argument('--output', required=True)
    p.add_argument('--stats')
    args=p.parse_args()
    stats=extract(args.pcap, args.output)
    if args.stats:
        with open(args.stats, 'w') as f: json.dump(stats, f, indent=2, sort_keys=True)
    print(json.dumps(stats, sort_keys=True), file=sys.stderr)

if __name__ == '__main__': main()
