"""Decode 90 contiguous daily frame files; reject unaccounted call paths or event writes."""
from collections import Counter, defaultdict
import argparse
import gzip
import json
import time
from eth_hash.auto import keccak
from collect import HERE, before, dump, trace_replay
from long_calls import FIRST, DAYS, PER_DAY, DAILY

FULL=HERE.with_name('farcaster-full')
OUT=HERE/'decoded'

def read_rows(path):
    with gzip.open(path,'rt') as f:
        for l in f:
            yield json.loads(l)

def abi_names():
    signatures={}
    for a in json.loads((HERE/'abi.json').read_text()):
        if a['type'] not in ('function','error'):continue
        def name(t):
            if t['type'].startswith('tuple'):
                return '('+','.join(map(name,t['components']))+')'+t['type'][5:]
            return t['type']
        sig=a['name']+'('+','.join(map(name,a['inputs']))+')'
        raw=keccak(sig.encode())
        signatures['0x'+raw[:4].hex()]=a['name']
    return signatures

def decode_day(blocks, events, state, methods):
    from extended_decode import decode
    return decode(blocks,events,state,methods)

def main(wait=False,verify=False):
    OUT.mkdir(exist_ok=True)
    events=defaultdict(list)
    for e in read_rows(FULL/'registry-logs.jsonl.gz'):
        events[(int(e['blockNumber'],16)-FIRST)//PER_DAY].append(e)
    edits=defaultdict(list)
    for row in read_rows(FULL/'writes.jsonl.gz'):
        edits[(row['b']-FIRST)//PER_DAY].append((row['b'],row['tx'],row['writes']))
    state=before()
    methods=abi_names()
    reports=[]
    for day in range(DAYS):
        path=DAILY/f'{day:02}-calls.jsonl.gz'
        while not path.exists():
            if not wait: raise FileNotFoundError(path)
            time.sleep(2)
        out=OUT/f'{day:02}-reads.jsonl.gz'
        manifest=OUT/f'{day:02}-audit.json'
        if not verify and out.exists() and manifest.exists():
            for b,tx,wr in edits[day]:
                for k,v in wr:
                    if v:state[k]=v
                    else:del state[k]
            reports.append(json.loads(manifest.read_text()))
            continue
        blocks=list(read_rows(path))
        try:
            rows,rep=decode_day(blocks,events[day],state,methods)
        except Exception:
            print('failure day',day,flush=True)
            raise
        actual=[(r['b'],r['tx'],r['writes']) for r in rows if r['writes']]
        assert actual==edits[day],day
        assert all((a['b'],a['txi'],a['i'])<(b['b'],b['txi'],b['i']) for a,b in zip(rows,rows[1:]))
        rep.update(day=day,query_count=len(rows),key_reads=sum(len(r['q']) for r in rows),
            counts_by_size=Counter(len(r['q']) for r in rows),writes=len(actual),
            frames=sum(len(b['traces']) for b in blocks),txs=len({r['tx'] for r in rows}),end_keys=len(state))
        if verify:
            cached=list(read_rows(out))
            canonical=json.loads(json.dumps(rows))
            assert cached==canonical,('different decoded rows',day)
        else:dump(out,rows,True)
        if not verify:manifest.write_text(json.dumps(rep,indent=2)+'\n')
        reports.append(rep)
        print(day,len(rows),len(actual),len(state),flush=True)
    report={'days':len(reports),'end_keys':len(state)}
    for k in ('query_count','key_reads','writes','frames','txs','direct_getter_output_checks','positive_signature_checks'):
        report[k]=sum(x[k] for x in reports)
    for k in ('counts_by_size','reverts','frame_counts'):
        report[k]=dict(sum((Counter({str(key):v for key,v in x[k].items()}) for x in reports),Counter()))
    assert report['writes']==138419 and report['end_keys']==326989
    (HERE/'long-audit.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wait',action='store_true');p.add_argument('--verify',action='store_true');a=p.parse_args();main(a.wait,a.verify)
