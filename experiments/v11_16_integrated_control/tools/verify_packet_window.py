"""Read-only independent classic-PCAP packet-window verifier for V11.13.

Unrecognized datalink/encapsulation is an explicit HOLD, not a successful proof.
No capture replay, socket calls, payload parsing, or application execution.
"""
from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

class UnsupportedCapture(ValueError):
    pass

def be16(s: bytes) -> int:
    return (s[0] << 8) | s[1]

def decode_headers(frame: bytes, linktype: int):
    if linktype == 1:  # Ethernet, including limited VLAN stacking
        if len(frame) < 14:
            return None
        ethertype = be16(frame[12:14]); offset = 14
        for _ in range(4):
            if ethertype not in (0x8100, 0x88a8, 0x9100):
                break
            if len(frame) < offset + 4:
                return None
            ethertype = be16(frame[offset+2:offset+4]); offset += 4
        if ethertype not in (0x0800, 0x86dd):
            return None
    elif linktype == 101:  # RAW
        offset = 0
    elif linktype == 113:  # SLL v1
        if len(frame) < 16 or be16(frame[14:16]) not in (0x0800, 0x86dd):
            return None
        offset = 16
    elif linktype == 276:  # SLL v2
        if len(frame) < 20 or be16(frame[0:2]) not in (0x0800, 0x86dd):
            return None
        offset = 20
    else:
        raise UnsupportedCapture('UNSUPPORTED_DATALINK_FOR_PROOF')
    if len(frame) < offset + 1:
        return None
    ip = frame[offset:]
    ver = ip[0] >> 4
    if ver == 4:
        if len(ip) < 20:
            return None
        ihl = (ip[0] & 15) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        frag = be16(ip[6:8]); nonfirst = bool(frag & 0x1fff)
        ip_total = be16(ip[2:4]); proto = ip[9]
        if ip_total < ihl:
            return None
        ip = ip[:min(ip_total, len(ip))]
        addr = str(ipaddress.IPv4Address(ip[16:20])); trans = ihl
    elif ver == 6:
        if len(ip) < 40:
            return None
        addr = str(ipaddress.IPv6Address(ip[24:40])); proto = ip[6]; trans = 40
        payload = be16(ip[4:6])
        if payload == 0:  # unsupported jumbograms
            return None
        ip = ip[:min(40+payload, len(ip))]
        nonfirst = False
        for _ in range(8):
            if proto not in (0, 43, 60, 44, 51):
                break
            if len(ip) < trans+2:
                return None
            nxt = ip[trans]
            if proto == 44:
                n = 8
                if len(ip) < trans+n:
                    return None
                nonfirst = bool(be16(ip[trans+2:trans+4]) & 0xfff8)
            elif proto == 51:
                n = (ip[trans+1]+2)*4
            else:
                n = (ip[trans+1]+1)*8
            if n < 8 or len(ip) < trans+n:
                return None
            trans += n; proto = nxt
            if nonfirst:
                break
    else:
        return None
    sport = dport = None
    flags = 0
    if not nonfirst and proto in (6,17):
        need = 20 if proto == 6 else 8
        if len(ip) >= trans+need:
            sport = be16(ip[trans:trans+2]); dport = be16(ip[trans+2:trans+4])
            if proto == 6:
                hdrlen = (ip[trans+12] >> 4) * 4
                if hdrlen < 20 or len(ip) < trans+hdrlen:
                    sport = dport = None
                else:
                    flags = ip[trans+13]
    return ver, proto, addr, sport, dport, flags

def measured_counts(path: Path, candidate: dict) -> dict:
    target = candidate['target']; kind = target['kind']
    result = {'packets': 0, 'wire_bytes': 0, 'tcp_syn': 0, 'tcp_synack': 0, 'tcp_rst': 0, 'response_packets': 0}
    with path.open('rb') as f:
        header = f.read(24)
        if len(header) != 24:
            raise UnsupportedCapture('INVALID_PCAP_HEADER')
        magic = header[:4]
        if magic == b'\xd4\xc3\xb2\xa1':
            endian, scale = '<', 1000
        elif magic == b'\xa1\xb2\xc3\xd4':
            endian, scale = '>', 1000
        elif magic == b'\x4d\x3c\xb2\xa1':
            endian, scale = '<', 1
        elif magic == b'\xa1\xb2\x3c\x4d':
            endian, scale = '>', 1
        else:
            raise UnsupportedCapture('UNSUPPORTED_PCAP_FORMAT_FOR_PROOF')
        _, _, _, _, snap, dlt = struct.unpack(endian+'HHiIII', header[4:])
        if snap == 0 or dlt not in (1, 101, 113, 276):
            raise UnsupportedCapture('UNSUPPORTED_DATALINK_FOR_PROOF')
        start, end = candidate['start_ns'], candidate['end_ns']
        while True:
            rec = f.read(16)
            if not rec:
                break
            if len(rec) != 16:
                raise UnsupportedCapture('TRUNCATED_PCAP_RECORD')
            sec, fraction, incl, orig = struct.unpack(endian+'IIII', rec)
            if incl > 16*1024*1024 or incl > snap or orig < incl:
                raise UnsupportedCapture('INVALID_PCAP_RECORD_LENGTH')
            packet = f.read(incl)
            if len(packet) != incl:
                raise UnsupportedCapture('TRUNCATED_PCAP_RECORD')
            if fraction >= (1_000_000_000 if scale == 1 else 1_000_000):
                raise UnsupportedCapture('INVALID_PCAP_TIMESTAMP_FRACTION')
            ts = sec*1_000_000_000+fraction*scale
            if ts < start or ts >= end:
                continue
            decoded = decode_headers(packet, dlt)
            if not decoded:
                continue
            ver, proto, ip, sport, dport, flags = decoded
            if ver != target['ip_version'] or proto != target['protocol'] or ip != target['ip']:
                continue
            if kind == 'service' and dport != target['port']:
                continue
            if kind == 'reflection' and sport != target['port']:
                continue
            if kind == 'protocol' and (sport is not None or dport is not None):
                # Protocol-only groups are for packets lacking usable L4 ports.
                continue
            result['packets'] += 1
            result['wire_bytes'] += orig
            if proto == 6 and sport is not None:
                if flags & 0x12 == 0x02: result['tcp_syn'] += 1
                if flags & 0x12 == 0x12: result['tcp_synack'] += 1
                if flags & 0x04: result['tcp_rst'] += 1
            if kind == 'reflection': result['response_packets'] += 1
    return result
