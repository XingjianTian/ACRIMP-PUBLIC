"""Capture the directly adjacent 72h of calls and recover ordered verified reads."""
import argparse
import collections
import concurrent.futures
import gzip
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name("farcaster-daily")
sys.path.insert(0,str(OLD))
import fetch_call_census as census
import trace_fetch
import trace_replay

FIRST, LAST = 112034650, 112164249

def dump(path, obj, lines=False):
    raw = (b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in obj) if lines
           else json.dumps(obj,separators=(',',':')).encode())
    tmp = path.with_suffix('.pending')
    tmp.write_bytes(gzip.compress(raw,mtime=0))
    tmp.replace(path)

def calls():
    census.OUT = HERE
    census.WORK = HERE.parents[2]/'work'/'native-full-calls'
    census.WORK.mkdir(exist_ok=True,parents=True)
    census.LAST = LAST
    starts = range(FIRST,LAST+1,5000)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        chunks = list(pool.map(census.chunk,starts))
    for lo,chunk in zip(starts,chunks):
        assert chunk[-1]['header']['number']==min(lo+4999,LAST)
    blocks = [b for c in chunks for b in c if b.get('traces')]
    assert all(a['header']['number'] < b['header']['number'] for a,b in zip(blocks,blocks[1:]))
    dump(HERE/'call-census.jsonl.gz',blocks,True)
    print('census',len(blocks),sum(len(b['traces']) for b in blocks),flush=True)

def logs():
    trace_fetch.WORK = HERE.parents[2]/'work'/'native-full-logs'
    trace_fetch.WORK.mkdir(exist_ok=True,parents=True)
    starts=range(FIRST,LAST+1,8000)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        events=[r for c in pool.map(lambda lo:trace_fetch.logs(lo,min(lo+7999,LAST)),starts) for r in c]
    assert events == sorted(events,key=lambda x:(int(x['blockNumber'],16),int(x['logIndex'],16)))
    assert len(events) == len({(e['blockHash'],e['logIndex']) for e in events})
    dump(HERE/'trace-logs.json.gz',events)
    print('events',len(events),flush=True)

def before():
    initial=json.load(gzip.open(OLD/'initial.json.gz'))
    for line in gzip.open(OLD/'trace.jsonl.gz'):
        for k,v in json.loads(line)['writes']:
            if v: initial[k]=v
            else: del initial[k]
    assert len(initial)==194065
    return initial

def decode():
    state=before()
    blocks=[json.loads(l) for l in gzip.open(HERE/'call-census.jsonl.gz')]
    events=json.load(gzip.open(HERE/'trace-logs.json.gz'))
    rows,stats=trace_replay.decode(blocks,events,state)
    independent=before()
    for e in events:
        t=e['topics']
        if t[0]==trace_replay.REGISTER:
            a=trace_replay.address(t[1])
            assert a not in independent
            independent[a]=int(t[2],16)
        elif t[0]==trace_replay.TRANSFER:
            a,b=map(trace_replay.address,t[1:3])
            v=independent.pop(a)
            assert v==int(t[3],16) and b not in independent
            independent[b]=v
        else:
            assert t[0] in (trace_replay.RECOVER,trace_replay.CHANGE)
    assert independent==state
    dump(HERE/'trace.jsonl.gz',rows,True)
    stats.update(first=FIRST,last=LAST,raw_blocks=len(blocks),events=len(events),
        reads=len(rows),key_reads=sum(len(r['q']) for r in rows),
        transactions=len({r['tx'] for r in rows}),writes=sum(bool(r['writes']) for r in rows),
        keys_written=sum(len(r['writes']) for r in rows),initial=194065,final=len(state),
        query_sizes=dict(collections.Counter(len(r['q']) for r in rows)),event_state_equal=True)
    (HERE/'trace-audit.json').write_text(json.dumps(stats,indent=2)+'\n')
    print(stats,flush=True)

def endpoints():
    import trace_endpoints
    rows=[json.loads(l) for l in gzip.open(HERE/'trace.jsonl.gz')]
    addrs=sorted({a for r in rows for a in r['q']})
    state=before()
    expected={FIRST-1:[state.get(a,0) for a in addrs]}
    for r in rows:
        for k,v in r['writes']:
            state[k]=v
    expected[LAST]=[state.get(a,0) for a in addrs]
    jobs=[(b,addrs[i:i+48]) for b in expected for i in range(0,len(addrs),48)]
    actual=collections.defaultdict(list)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for (b,_),rs in zip(jobs,pool.map(lambda j:trace_endpoints.get_values(*j),jobs)):
            actual[b].extend(rs)
    assert actual==expected
    dump(HERE/'trace-endpoints.json.gz',dict(blocks=[FIRST-1,LAST],addresses=addrs,
         before=actual[FIRST-1],after=actual[LAST]))
    print('endpoint checks',2*len(addrs),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('stage',choices=['calls','logs','decode','endpoints'])
    globals()[p.parse_args().stage]()
