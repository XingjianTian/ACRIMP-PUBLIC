"""Compare every registry log with a second RPC gateway; ignores provider-specific annotations."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from collect import HERE,FIRST,LAST,REG,rpc

SECOND='https://optimism.gateway.tenderly.co'
CORE=('blockHash','blockNumber','transactionHash','transactionIndex','logIndex','address','data','topics')
STEP=9000

def fetch(lo,hi):
    try:
        rows=rpc('eth_getLogs',[{'address':REG,'fromBlock':hex(lo),'toBlock':hex(hi)}],SECOND)
        if len(rows)>=10000:raise OverflowError
    except OverflowError:
        if lo>=hi: raise
        mid=(lo+hi)//2
        return fetch(lo,mid)+fetch(mid+1,hi)
    assert all(not r.get('removed',False) for r in rows)
    return [tuple(r[k] for k in CORE) for r in rows]

def main():
    primary=defaultdict(list)
    with gzip.open(HERE/'registry-logs.jsonl.gz','rt') as f:
        for line in f:
            r=json.loads(line);idx=(int(r['blockNumber'],16)-FIRST)//STEP
            primary[idx].append(tuple(r[k] for k in CORE))
    def check(lo):
        idx=(lo-FIRST)//STEP
        refs=fetch(lo,min(LAST,lo+STEP-1))
        assert refs==primary[idx],(lo,len(refs),len(primary[idx]))
        return len(refs)
    spans=list(range(FIRST,LAST+1,STEP))
    with ThreadPoolExecutor(6) as pool:
        counts=list(pool.map(check,spans))
    audit={'secondary':SECOND,'first':FIRST,'last':LAST,'ranges':len(counts),'logs':sum(counts),
           'identical_fields_in_order':CORE,'matched':True}
    print(audit,flush=True)
    (HERE/'secondary-log-audit.json').write_text(json.dumps(audit,indent=2)+'\n')
if __name__=='__main__':main()
