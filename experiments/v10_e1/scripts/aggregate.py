#!/usr/bin/env python3
"""Aggregate held-out per-capture evaluation reports, never pool unlabeled windows."""
import argparse
import json
import math
import statistics
from pathlib import Path

def safe_div(a,b):return round(a/b,8) if b else None

def aggregate(reports):
    if not reports:raise ValueError('At least one real evaluation report required')
    ids=[r.get('capture_id') for r in reports]
    if None in ids or len(set(ids))!=len(ids):
        raise ValueError('Unique capture IDs required; never count same capture twice')
    result={'report_count':len(reports),'capture_ids':ids,'views':{},
            'capture_qualifications':{r['capture_id']:r['qualification'] for r in reports}}
    devices={r.get('device') for r in reports if r.get('scenario_type')=='benign' and r.get('device')}
    families={r.get('malware_family') for r in reports if r.get('scenario_type')=='malware' and r.get('malware_family')}
    result['benign_device_types']=sorted(devices)
    result['malware_families']=sorted(families)
    for view in ('metrics','host_metrics'):
        result['views'][view]={}
        for width in ('1','5','60'):
            rs=[r[view][width] for r in reports]
            tp=sum(r['TP'] for r in rs);fp=sum(r['FP'] for r in rs)
            fn=sum(r['FN'] for r in rs);tn=sum(r['TN'] for r in rs)
            rec=[r['recall'] for r in rs if r['recall'] is not None]
            fpr=[r['fpr'] for r in rs if r['fpr'] is not None]
            benign_fp=sum(r[view][width]['FP'] for r in reports if r['scenario_type']=='benign')
            benign_hrs=sum(r['packet_capture_hours'] for r in reports if r['scenario_type']=='benign')
            result['views'][view][width]={
                'TP':tp,'FP':fp,'FN':fn,'TN':tn,
                'micro_recall':safe_div(tp,tp+fn),'micro_precision':safe_div(tp,tp+fp),
                'micro_fpr':safe_div(fp,fp+tn),
                'capture_macro_recall':round(statistics.mean(rec),8) if rec else None,
                'capture_macro_fpr':round(statistics.mean(fpr),8) if fpr else None,
                'false_positive_windows_per_benign_capture_hour':safe_div(benign_fp,benign_hrs),
                'unscorable_windows':sum(r['unknown_excluded_windows'] for r in rs),
                'scored_windows':sum(r['scored_windows'] for r in rs),
                'orphan_alert_windows':sum(r['orphan_alert_windows'] for r in rs)}
    # This is an evidentiary status, not a performance PASS or an SSM authorization.
    if len(devices)<2 or len(families)<2:
        result['stage']='INDEPENDENT_SCENARIO_COVERAGE_HOLD'
    elif any(r['qualification']!='ALIGNMENT_CANDIDATE_REVIEW_REQUIRED' for r in reports):
        result['stage']='LABEL_ALIGNMENT_HOLD'
    else:
        result['stage']='INDEPENDENT_REVIEW_REQUIRED'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('reports',nargs='+');p.add_argument('--output',required=True)
    a=p.parse_args()
    data=aggregate([json.loads(Path(n).read_text()) for n in a.reports])
    Path(a.output).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print('Wrote',a.output,'stage=',data['stage'])
if __name__=='__main__':main()
