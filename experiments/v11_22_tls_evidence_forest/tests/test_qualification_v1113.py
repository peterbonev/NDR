"""V11.13 detached trust gate: fixtures are SYNTHETIC, never real attack truth."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from qualify_attack import qualify, canonical


def put(path, obj):
    path.write_bytes(json.dumps(obj, sort_keys=True, indent=2).encode() + b'\n')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frame(proto=6, sport=50000, dport=25565, flags=2):
    ip = bytes([0x45,0,0,40 if proto==6 else 28,0,0,0,0,64,proto,0,0,10,1,1,1,10,1,1,2])
    if proto==6:
        l4=struct.pack('!HHIIHHHH',sport,dport,0,0,(5<<12)|flags,1024,0,0)
    else:
        l4=struct.pack('!HHHH',sport,dport,8,0)
    return b'\x11'*12 + b'\x08\x00' + ip + l4


def pcap_bytes(proto=6, sport=50000, dport=25565, flags=2):
    f=frame(proto,sport,dport,flags)
    return (b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiiii',2,4,0,0,65535,1)+
            b''.join(struct.pack('<IIII',42,i,len(f),len(f))+f for i in (0,1)))


class Bundle:
    def __init__(self, base, vector='G02'):
        self.base=Path(base)
        self.root=self.base/'bundle';self.root.mkdir()
        self.trust_file=self.base/'trusted_public_keys.json'
        self.priv={x:Ed25519PrivateKey.generate() for x in ('alice','bob','telemetry')}
        public=[]
        for name,key in self.priv.items():
            value=key.public_key().public_bytes(serialization.Encoding.Raw,
                                                serialization.PublicFormat.Raw).hex()
            public.append({'key_id':name,'role':'impact' if name=='telemetry' else 'reviewer',
                           'public_key_hex':value, 'principal_id':name})
        put(self.trust_file, {'schema':'hfx.ndr.trusted_keys.v1','keys':public})
        self.target={'ip_version':4,'ip':'10.1.1.2','protocol':6 if vector=='G02' else 17,
                     'kind':'reflection' if vector=='G04' else 'service',
                     'port':53 if vector=='G04' else 25565}
        port_from=53 if vector=='G04' else 50000
        cap=pcap_bytes(self.target['protocol'],port_from,25565)
        self.root.joinpath('trace.pcap').write_bytes(cap)
        capsha=hashlib.sha256(cap).hexdigest()
        self.candidate={'schema':'hfx.ndr.candidate.v1', 'candidate_id':'synthetic-window-001',
                        'capture_sha256':capsha,'timestamp_basis':'capture_event_ns',
                        'vector':vector,'target':self.target,'start_ns':42_000_000_000,
                        'end_ns':43_000_000_000}
        self.evidence={'schema':'hfx.ndr.evidence.v1','candidate_id':self.candidate['candidate_id'],
                       'capture_sha256':capsha,'vector':vector,'target':self.target,
                       'start_ns':42_000_000_000,'end_ns':43_000_000_000,
                       'counts':{'packets':2,'wire_bytes':len(frame(self.target['protocol'],port_from,25565))*2,
                                 ('tcp_syn' if vector=='G02' else 'response_packets' if vector=='G04' else 'packets'):2}}
        self.candidate['evidence_sha256']=put(self.root/'facts.json',self.evidence)
        self.labels={'schema':'hfx.ndr.labels.v1','capture_sha256':capsha,
                     'windows':[{'vector':vector,'target':self.target,'start_ns':40_000_000_000,
                                 'end_ns':50_000_000_000,'label':'ATTACK'}]}
        self.candidate['label_sha256']=put(self.root/'labels.json',self.labels)
        self.candidate_sha=put(self.root/'candidate.json',self.candidate)
        self.support={'schema':'hfx.ndr.independent_support.v1','source':'service_telemetry',
                      'observation':'SERVICE_DEGRADATION','observation_id':'lab_monitor_x',
                      'start_ns':41_000_000_000,'end_ns':44_000_000_000}
        support_sha=put(self.root/'independent_support.json',self.support)
        binding={'candidate_sha256':self.candidate_sha,'evidence_sha256':self.candidate['evidence_sha256'],
                 'label_sha256':self.candidate['label_sha256']}
        for name in ('alice','bob'):
            self.write_signed(name, {'schema':'hfx.ndr.review.v1','key_id':name, 'principal_id':name,
                'method':'independent_packet_review','verdict':'ATTACK_CONFIRMED',**binding})
        self.write_signed('telemetry', {'schema':'hfx.ndr.impact.v1','key_id':'telemetry','principal_id':'telemetry',
            'source':'service_telemetry','observation':'SERVICE_DEGRADATION',
            'start_ns':41_000_000_000,'end_ns':44_000_000_000,
            'support_sha256':support_sha,**binding})
        self.bundle={'schema':'hfx.ndr.qualification.bundle.v1','capture_file':'trace.pcap',
                     'candidate_file':'candidate.json','evidence_file':'facts.json',
                     'label_file':'labels.json','reviews':['alice.json','bob.json'],
                     'independent_support_file':'independent_support.json','impact_file':'telemetry.json'}
        self.save()

    def write_signed(self,keyid,body):
        x={**body, 'signature_hex':self.priv[keyid].sign(canonical(body)).hex()}
        put(self.root/(keyid+'.json'),x)

    def save(self):
        put(self.root/'bundle.json',self.bundle)

    def evaluate(self):
        return qualify(self.root/'bundle.json',self.trust_file)


class Qualification(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.b=Bundle(self.t.name)

    def hold(self, reason):
        q=self.b.evaluate()
        self.assertEqual(q['status'],'HOLD',q)
        self.assertEqual(q['reason'],reason,q)
        self.assertFalse(q['live_activation'])
        self.assertFalse(q['ssm_training_admitted'])

    def test_signed_independent_reviews_plus_impact_can_qualify_synthetic_fixture(self):
        q=self.b.evaluate()
        self.assertEqual(q['status'],'PROVEN_ATTACK',q)
        self.assertEqual(q['proven_attacker_ip_count'],0)
        self.assertEqual(q['review_key_ids'],['alice','bob'])
        self.assertFalse(q['live_activation'])
        self.assertFalse(q['hyperroot_published'])
        self.assertFalse(q['ssm_training_admitted'])

    def test_candidate_metadata_cannot_self_promote(self):
        self.b.bundle['reviews']=[];self.b.save()
        self.hold('TWO_REVIEWS_REQUIRED')

    def test_missing_impact(self):
        self.b.bundle['impact_file']='does-not-exist.json';self.b.save()
        self.hold('MISSING_OR_OVERSIZED_METADATA')

    def test_two_copies_of_one_reviewer_are_not_independent(self):
        self.b.bundle['reviews']=['alice.json','alice.json'];self.b.save()
        self.hold('DUPLICATE_REVIEWER')

    def test_modified_capture_denied(self):
        with (self.b.root/'trace.pcap').open('ab') as f:f.write(b'X')
        self.hold('CAPTURE_SHA256_MISMATCH')

    def test_modified_ground_truth_label_denied(self):
        self.b.labels['windows'][0]['label']='BENIGN';put(self.b.root/'labels.json',self.b.labels)
        self.hold('LABEL_SHA256_MISMATCH')

    def test_reviewer_signature_tampering_denied(self):
        path=self.b.root/'alice.json';doc=json.loads(path.read_text());doc['verdict']='INCONCLUSIVE'
        put(path,doc);self.hold('SIGNATURE_VERIFICATION_FAILED')

    def test_review_with_wrong_key_role_denied(self):
        self.b.bundle['reviews']=['alice.json','telemetry.json'];self.b.save()
        self.hold('INVALID_SIGNED_SCHEMA')

    def test_service_telemetry_changed_denied(self):
        self.b.support['observation']='NORMAL';put(self.b.root/'independent_support.json',self.b.support)
        self.hold('IMPACT_SUPPORT_DIGEST_MISMATCH')

    def test_untrusted_keys_from_bundle_denied(self):
        self.b.trust_file=self.b.root/'trusted.json'
        put(self.b.trust_file,{'schema':'hfx.ndr.trusted_keys.v1','keys':[]})
        self.hold('TRUST_MUST_BE_OUT_OF_BAND')

    def test_duplicate_json_keys_denied(self):
        (self.b.root/'bundle.json').write_text('{"schema":"x","schema":"y"}')
        self.hold('DUPLICATE_JSON_KEY')

    def test_evidence_count_incorrect_denied(self):
        self.b.evidence['counts']['packets']=3
        self.b.candidate['evidence_sha256']=put(self.b.root/'facts.json',self.b.evidence)
        put(self.b.root/'candidate.json',self.b.candidate)
        self.hold('PACKET_FACT_REPLAY_MISMATCH')

    def test_time_basis_local_receive_not_equivalent_to_capture_time(self):
        self.b.candidate['timestamp_basis']='local_receive_monotonic_ns'
        put(self.b.root/'candidate.json',self.b.candidate)
        self.hold('UNSUPPORTED_TIME_BASIS')

    def test_no_packet_aligned_label(self):
        self.b.labels['windows'][0]['start_ns']=43_000_000_000
        self.b.candidate['label_sha256']=put(self.b.root/'labels.json',self.b.labels)
        put(self.b.root/'candidate.json',self.b.candidate)
        self.hold('NO_INDEPENDENT_MATCHING_LABEL_WINDOW')

    def test_bundled_absolute_reference_rejected(self):
        self.b.bundle['capture_file']='/etc/passwd';self.b.save()
        self.hold('INVALID_RELATIVE_PATH')

    def test_g04_reflection_source_port_evidence(self):
        # Make separate temp root (same parent holds independent registry).
        with tempfile.TemporaryDirectory() as td:
            b=Bundle(td,vector='G04')
            self.assertEqual(b.evaluate()['status'],'PROVEN_ATTACK')


    def test_conflicting_benign_label_blocks_promotion(self):
        self.b.labels['windows'].append({'vector':'G02','target':self.b.target,
            'start_ns':42_000_000_000,'end_ns':43_000_000_000,'label':'BENIGN'})
        self.b.candidate['label_sha256']=put(self.b.root/'labels.json',self.b.labels)
        put(self.b.root/'candidate.json',self.b.candidate)
        self.hold('CONFLICTING_GROUND_TRUTH_WINDOW')

    def test_two_keys_owned_by_same_principal_do_not_count_as_two_analysts(self):
        trust=json.loads(self.b.trust_file.read_text())
        trust['keys'][1]['principal_id']='alice'
        put(self.b.trust_file,trust)
        body=json.loads((self.b.root/'bob.json').read_text())
        body.pop('signature_hex');body['principal_id']='alice'
        self.b.write_signed('bob',body)
        self.hold('DUPLICATE_REVIEWER')

    def test_g01_signed_fixture_can_qualify_when_independent_evidence_exists(self):
        with tempfile.TemporaryDirectory() as td:
            b=Bundle(td,vector='G01')
            self.assertEqual(b.evaluate()['status'],'PROVEN_ATTACK')

    def test_signed_impact_outside_window_rejected(self):
        body=json.loads((self.b.root/'telemetry.json').read_text())
        body.pop('signature_hex')
        body['start_ns']=100_000_000_000;body['end_ns']=110_000_000_000
        self.b.write_signed('telemetry',body)
        self.hold('IMPACT_OUTSIDE_CANDIDATE_WINDOW')

    def test_reviewer_wrong_evidence_digest_rejected(self):
        doc=json.loads((self.b.root/'alice.json').read_text())
        doc.pop('signature_hex')
        doc['evidence_sha256']='a'*64
        self.b.write_signed('alice',doc)
        self.hold('REVIEW_EVIDENCE_BINDING_FAILED')

if __name__=='__main__':unittest.main()
