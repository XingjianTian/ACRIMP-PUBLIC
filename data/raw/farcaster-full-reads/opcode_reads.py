"""Audit storage reads in OOG frames against the archived opcode stack (no semantic guess)."""
import functools
import json
import subprocess
from eth_hash.auto import keccak
from collect import HERE,census

DIR=HERE/'oog'
RPC=['https://optimism.api.onfinality.io/public','https://optimism-mainnet.gateway.tatum.io','https://optimism.drpc.org']

@functools.cache
def slot(address):
    pre=bytes.fromhex(address[2:]).rjust(32,b'\0')+(9).to_bytes(32,'big')
    return int.from_bytes(keccak(pre),'big')

def inspect(b,frame,keys):
    txi=frame['transactionIndex']
    tx=next(t['hash'] for t in b['transactions'] if t['transactionIndex']==txi)
    path=DIR/(tx+'-'+'.'.join(map(str,frame['traceAddress']))+'.json')
    if path.exists(): return json.loads(path.read_text())['reads']
    DIR.mkdir(exist_ok=True)
    req={'jsonrpc':'2.0','id':1,'method':'debug_traceTransaction','params':[tx,
         {'disableMemory':True,'disableStack':False,'disableStorage':True,'timeout':'25s'}]}
    for url in RPC:
        raw=subprocess.run(['curl','-fsSL','--compressed','--max-time','35','-H','Content-Type: application/json',
            '--data',json.dumps(req),url],capture_output=True)
        if raw.returncode:continue
        try:logs=json.loads(raw.stdout)['result']['structLogs']
        except (KeyError,TypeError,ValueError):continue
        break
    else:raise RuntimeError('opcode trace unavailable '+tx)
    frames=sorted((r for r in b['traces'] if r['transactionIndex']==txi),key=lambda r:r['traceAddress'])
    entries=[]
    if frames[0]['traceAddress']==[]:entries.append((0,1))
    for i,step in enumerate(logs[:-1]):
        if step['op'] in ('CALL','STATICCALL','DELEGATECALL','CALLCODE') and int(step['stack'][-2],16)==int(census.REGISTRY,16):
            entries.append((i+1,step['depth']+1))
    assert len(entries)==len(frames),(tx,len(entries),len(frames))
    idx=next(i for i,r in enumerate(frames) if r['traceAddress']==frame['traceAddress'])
    j,depth=entries[idx]
    targets={slot(k):k for k in keys}
    reads=[]
    while j<len(logs) and logs[j]['depth']>=depth:
        s=logs[j]
        if s['depth']==depth and s['op']=='SLOAD' and int(s['stack'][-1],16) in targets:
            if j+1<len(logs) and logs[j+1]['depth']==depth:
                reads.append(dict(address=targets[int(s['stack'][-1],16)],fid=int(logs[j+1]['stack'][-1],16),
                           step=j,pc=s['pc'],slot=s['stack'][-1]))
        j+=1
    audit=dict(tx=tx,traceAddress=frame['traceAddress'],rpc=url,depth=depth,reads=reads)
    path.write_text(json.dumps(audit,indent=2)+'\n')
    return reads
