#!/usr/bin/env python3
"""Cold offline evaluation runner; no network, no automatic alarm or retention."""
import argparse, json, os, shutil, subprocess, tempfile
from pathlib import Path
from i40t_metrics import evaluate, sha

def run(screen, pcap, journal, labels, generation, capacity, arena_bytes, output, batch_width=8):
    if not 1<=batch_width<=16: raise ValueError("invalid batch width")
    paths={k:Path(v).resolve(strict=True) for k,v in [('screen',screen),('pcap',pcap),('journal',journal),('labels',labels)]}
    output=Path(output).absolute()
    if output.exists(): raise ValueError('output already exists')
    before={k:sha(v) for k,v in paths.items()}
    tmp=Path(tempfile.mkdtemp(prefix='.i40t-',dir=output.parent))
    try:
        csv=tmp/'predictions.csv'; log=tmp/'screen.log'
        with csv.open('xb') as f,log.open('xb') as g:
            subprocess.run([str(paths[k]) for k in ('screen','pcap','journal')]+[str(generation),str(capacity),str(arena_bytes),str(batch_width)],stdout=f,stderr=g,check=True)
        result=evaluate(paths['pcap'],csv,paths['labels'],generation)
        if before!={k:sha(v) for k,v in paths.items()}: raise ValueError('input or executable changed during evaluation')
        result['batch_width']=batch_width;result['run_inputs_sha256']=before;result['uniform_capacity']=capacity;result['arena_bytes']=arena_bytes
        result['screen_log_sha256']=sha(log)
        result['qualification']='REFERENCE_ONLY; external dataset provenance, journal freeze and production build must be verified separately'
        (tmp/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        if output.exists(): raise ValueError('output appeared during evaluation')
        os.rename(tmp,output)
        return result
    finally:
        if tmp.exists(): shutil.rmtree(tmp)

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('screen','pcap','journal','labels','output'):a.add_argument('--'+k,required=True)
    for k in ('generation','capacity','arena-bytes'):a.add_argument('--'+k,type=int,required=True)
    a.add_argument('--batch-width',type=int,default=8);v=a.parse_args()
    try: r=run(v.screen,v.pcap,v.journal,v.labels,v.generation,v.capacity,v.arena_bytes,v.output,v.batch_width)
    except (ValueError,OSError,subprocess.CalledProcessError) as e:a.exit(2,f'HOLD: {e}\n')
    print(f"REFERENCE_ONLY: {r['packets']} packets; report at {v.output}/report.json")
if __name__=='__main__':main()
