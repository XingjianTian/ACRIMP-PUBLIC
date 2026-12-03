"""Derive ordered address/FID writes and independently validate the final state by archive eth_call."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import sys
from collect import HERE, PILOT, FIRST, LAST, DAY, REG, dump
sys.path.insert(0,str(PILOT))
from trace_replay import REGISTER,TRANSFER,RECOVER,CHANGE,address
from trace_endpoints import get_values

def replay():
    init=json.load(gzip.open(HERE/'initial.json.gz','rt'))
    prior=json.loads((PILOT/'end-audit.json').read_text())
    assert hashlib.sha256(json.dumps(init,sort_keys=True,separators=(',',':')).encode()).hexdigest()==prior['final_sha256_compact_sorted_json']
    state=init.copy()
    owners={v:k for k,v in state.items()}
    assert len(owners)==len(state)
    last_registered=max(owners)
    counts=Counter();days=[Counter() for _ in range(90)]
    prev=(FIRST-1,-1);recovery=None;touched=set();rows=[]
    with gzip.open(HERE/'registry-logs.jsonl.gz','rt') as f:
        for line in f:
            r=json.loads(line);t=r['topics'];b=int(r['blockNumber'],16);i=int(r['logIndex'],16)
            assert prev<(b,i) and FIRST<=b<=LAST and r['address']==REG and not r['removed']
            prev=b,i
            assert int(r['blockTimestamp'],16)==1699668077+(b-FIRST)*2
            tx=r['transactionHash'];idx=[i];ds=days[(b-FIRST)//DAY];ds['logs']+=1
            if recovery is not None:assert t[0]==TRANSFER and (tx,t[1:])==recovery[:2]
            if t[0]==REGISTER:
                k,v=address(t[1]),int(t[2],16)
                assert k not in state and v not in owners and v==last_registered+1
                last_registered=v
                state[k]=v;owners[v]=k;edits=[[k,v]];kind='register'
            elif t[0]==RECOVER:
                src,dst,v=address(t[1]),address(t[2]),int(t[3],16)
                assert state[src]==v and owners[v]==src and dst not in state
                recovery=tx,t[1:],i
                counts['Recover_event']+=1
                continue
            elif t[0]==TRANSFER:
                src,dst,v=address(t[1]),address(t[2]),int(t[3],16)
                assert state.pop(src)==v and owners[v]==src and dst not in state
                state[dst]=v;owners[v]=dst;edits=[[dst,v],[src,0]]
                kind='recover' if recovery is not None else 'transfer'
                if recovery is not None:idx.insert(0,recovery[2])
                recovery=None
            elif t[0]==CHANGE:
                assert int(t[1],16) in owners
                counts['ChangeRecoveryAddress']+=1
                continue
            else:raise ValueError((b,tx,t[0]))
            counts[kind]+=1;ds[kind]+=1;touched.update(k for k,_ in edits)
            rows.append(dict(b=b,txi=int(r['transactionIndex'],16),i=i,ts=int(r['blockTimestamp'],16),
                             tx=tx,kind=kind,q=[],expected=[],writes=edits,log_indices=idx))
    assert recovery is None and len(state)==len(owners)==len(init)+counts['register']
    assert all(state[k]==v for v,k in owners.items())
    assert counts['Recover_event']==counts['recover']
    assert sum(d['logs'] for d in days)==sum(counts.values())
    dump(HERE/'writes.jsonl.gz',rows,True)
    meta=dict(initial=len(init),final=len(state),changed_addresses=len(touched),updates=len(rows),
              distinct_update_tx=len({r['tx'] for r in rows}),key_writes=sum(len(r['writes']) for r in rows),
              first_registered=max(init.values())+1,last_registered=last_registered,counts=counts,daily=days)
    (HERE/'replay-audit.json').write_text(json.dumps(meta,indent=2)+'\n')
    print({k:v for k,v in meta.items() if k!='daily'},flush=True)
    return state,touched

def final_audit(state,touched,workers,batch):
    keys=sorted(state.keys()|touched)
    # Every final member, plus every old address removed from the dictionary by a transfer.
    results=[keys[i:i+batch] for i in range(0,len(keys),batch)]
    with ThreadPoolExecutor(workers) as pool:
        def validate(group):
            observed=get_values(LAST,group)
            assert observed==[state.get(k,0) for k in group],group
            return list(zip(group,observed))
        dump(HERE/'final-eth-calls.jsonl.gz',(pair for records in pool.map(validate,results) for pair in records),True)
    (HERE/'endpoint-audit.json').write_text(json.dumps(dict(
        block=LAST,checked_keys=len(keys),final_members=len(state),checked_absences=len(keys)-len(state),
        changed_keys=len(touched),calls=len(results),batch=batch,
        source='Historical eth_call via Multicall3.aggregate3 using mainnet.optimism.io; checks every final member and every address modified during window. Not a native state proof.'),indent=2)+'\n')
    print('Verified',len(keys),'final archive values',flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--verify',action='store_true')
    p.add_argument('--batch',type=int,default=256);p.add_argument('--workers',type=int,default=5);a=p.parse_args()
    state,touched=replay()
    if a.verify:final_audit(state,touched,a.workers,a.batch)
