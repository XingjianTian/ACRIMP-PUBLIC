"""Continuous native Farcaster queries with no synthesis, seeds, filtering or test-day removal."""
import gzip
import json
from statistics import median
from unittest.mock import patch

from screening.daily_binding import replay
from . import bench, policies, sparse_check

OUT = replay.ROOT/'results'/'binding-full'
NEW = replay.ROOT/'data'/'raw'/'farcaster-full-reads'
CONFIGS = {**sparse_check.CONFIGS, 'partial_q32': ('partial_q8',32)}

def continuation(initial,old):
    snapshot=initial.copy()
    for r in old:
        for k,v in r.writes:
            if v: snapshot[k]=v
            else: del snapshot[k]
    assert len(snapshot)==194065
    state=snapshot.copy()
    rows=[]
    with gzip.open(NEW/'trace.jsonl.gz') as f:
        for line in f:
            row=json.loads(line)
            query=tuple(map(replay.address,row['q']))
            writes=tuple((replay.address(k),v) for k,v in row['writes'])
            truth=tuple(row['expected'])
            assert tuple(state.get(k,0) for k in query)==truth
            rows.append(replay.Row(row['b'],row['txi'],row['i'],row['tx'],row['kind'],query,writes,truth))
            for k,v in writes:
                if v: state[k]=v
                else: del state[k]
    assert all(a.version()<b.version() for a,b in zip(rows,rows[1:]))
    return snapshot,rows

def main():
    initial,old=replay.inputs()
    snapshot,new=continuation(initial,old)
    assert old[-1].version()<new[0].version()
    results=[]
    with patch.object(policies,'make_client',sparse_check.factory),patch.object(replay,'execute',sparse_check.execute):
        for label,base,rows in [('new72h',snapshot,new),('continuous144h',initial,old+new)]:
            for rep in range(3):
                out,_,_=bench.one(base,rows,CONFIGS,rep)
                for r in out:
                    assert r['bytes']==r['request_B']+r['reply_B']
                    assert r['keys']==sum(len(row.q) for row in rows)
                    assert r['versions']==sum(bool(row.writes) for row in rows)
                    r['window']=label
                    r['query_ns']=r['client_ns']+r['server_ns']-r['setup_ns']
                results.extend(out)
                bench.write_csv(OUT/'native-repeats.csv',results)
                print(label,rep,len(rows),flush=True)
    summary=[]
    for label in ('new72h','continuous144h'):
        for c in CONFIGS:
            group=[r for r in results if r['strategy']==c and r['window']==label]
            assert len({r['bytes'] for r in group})==1 and len(group)==3
            first=group[0]
            summary.append(dict(strategy=c,window=label,bytes=first['bytes'],calls=first['calls'],
                keys=first['keys'],request_B=first['request_B'],reply_B=first['reply_B'],
                versions=first['versions'],writes=first['writes'],
                offers=first.get('partial_offers',0),peak_B=first['peak_cache_B'],
                total_ms=median(r['total_ns'] for r in group)/1e6,
                online_ms=median(r['query_ns'] for r in group)/1e6))
    bench.write_csv(OUT/'native-summary.csv',summary)

if __name__=='__main__':
    main()
