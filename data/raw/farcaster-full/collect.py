"""Collect all unfiltered logs of one OP registry across a fixed disjoint 90-day interval."""
import argparse
import gzip
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
PILOT = HERE.parent/'farcaster-daily'
WORK = HERE.parents[2]/'work'/'farcaster-full-logs'
RPC = 'https://mainnet.optimism.io'
REG = '0x00000000fc6c5f01fc30151999387bb99a9f489b'
FIRST = 112034650
DAY = 43200
LAST = FIRST+90*DAY-1
STEP = 9000

def rpc(method, params, url=RPC):
    req=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params})
    for attempt in range(7):
        res=subprocess.run(['curl','-fsSL','--compressed','--connect-timeout','10','--max-time','42',
                            '-H','Content-Type: application/json','--data',req,url],capture_output=True)
        if not res.returncode:
            obj=json.loads(res.stdout)
            if 'result' in obj:return obj['result']
            msg=obj.get('error',{})
            if any(k in str(msg).lower() for k in ['range','limit','large','more than','too many result']):
                if 'rate' not in str(msg).lower():raise OverflowError(msg)
        time.sleep(min(2**attempt,8))
    raise ValueError((method,params,res.stderr[:200], res.stdout[:180]))

def dump(path, value, lines=False):
    tmp=path.with_name(path.name+'.tmp')
    with gzip.open(tmp,'wt',compresslevel=3) as f:
        if lines:
            for item in value:f.write(json.dumps(item,separators=(',',':'))+'\n')
        else:json.dump(value,f,separators=(',',':'))
    tmp.replace(path)

def pull(lo,hi):
    try:
        rows=rpc('eth_getLogs',[{'address':REG,'fromBlock':hex(lo),'toBlock':hex(hi)}])
        if len(rows)>=10000:raise OverflowError('possible log response cap')
    except OverflowError:
        if hi==lo:raise
        mid=(hi+lo)//2
        return pull(lo,mid)+pull(mid+1,hi)
    for r in rows:
        assert r['address']==REG and not r['removed'] and lo<=int(r['blockNumber'],16)<=hi
    return rows

def fetch(lo):
    hi=min(lo+STEP-1,LAST)
    path=WORK/f'{lo}-{hi}.json.gz'
    if not path.exists():dump(path,pull(lo,hi))
    return path

def initial():
    with gzip.open(PILOT/'initial.json.gz','rt') as f:state=json.load(f)
    with gzip.open(PILOT/'trace.jsonl.gz','rt') as f:
        for line in f:
            row=json.loads(line)
            assert [state.get(k,0) for k in row['q']]==row['expected']
            for k,v in row['writes']:
                if v:state[k]=v
                else:del state[k]
    assert len(state)==194065
    dump(HERE/'initial.json.gz',state)
    return state

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--workers',type=int,default=6);opts=parser.parse_args()
    WORK.mkdir(exist_ok=True,parents=True)
    initial()
    starts=list(range(FIRST,LAST+1,STEP))
    with ThreadPoolExecutor(opts.workers) as pool:
        for i,_ in enumerate(pool.map(fetch,starts),1):
            if i%50==0 or i==len(starts):print(f'{i}/{len(starts)} RPC ranges',flush=True)
    def merged():
        for lo in starts:
            with gzip.open(fetch(lo),'rt') as f:yield from json.load(f)
    dump(HERE/'registry-logs.jsonl.gz',merged(),True)
    lower=rpc('eth_getBlockByNumber',[hex(FIRST),False])
    upper=rpc('eth_getBlockByNumber',[hex(LAST),False])
    assert int(upper['timestamp'],16)-int(lower['timestamp'],16)==2*(LAST-FIRST)
    metadata={'chain':int(rpc('eth_chainId',[]),16),'registry':REG,'rpc':RPC,'ranges':len(starts),
              'bounds':[{k:b[k] for k in ('number','timestamp','hash','stateRoot')} for b in (lower,upper)],
              'query':'eth_getLogs with single address and no topic filters; disjoint inclusive ranges; split on limit or 10000 logs'}
    assert metadata['chain']==10
    (HERE/'coverage.json').write_text(json.dumps(metadata,indent=2)+'\n')
if __name__=='__main__': main()
