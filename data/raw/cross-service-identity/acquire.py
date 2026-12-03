"""Run with uv run --no-project --with eth-abi --with 'eth-hash[pycryptodome]' python acquire.py."""
import gzip
import json
import subprocess
import time
from pathlib import Path
from eth_abi import encode, decode
from eth_hash.auto import keccak

OUT = Path(__file__).resolve().parent
START, END, DEPLOY = 13_400_000, 13_420_000, 12_011_577
POH = '0xc5e9ddebb09cd64dfacab4011a0d5cedaf7c9bdb'
UBI = '0xdd1ad9a21ce722c151a836373babe42c868ce9a4'
MULTICALL = '0x5ba1e12693dc8f9c48aad8770482f4739bEed696'
SQD = 'https://portal.sqd.dev/datasets/ethereum-mainnet/stream'
RPC = ['https://eth.drpc.org','https://eth.blockscout.com/api/eth-rpc','https://1rpc.io/eth']
def selector(sig):
    return '0x' + keccak(sig.encode()).hex()[:8]
ADD = '0x' + keccak(b'AddSubmission(address,uint256)').hex()
GET = selector('isRegistered(address)')
DUR = selector('changeDurations(uint64,uint64,uint64)')
fields = dict.fromkeys(['transactionIndex','traceAddress','type','callType','callFrom','callTo','callInput','callResultOutput','error','revertReason'],True)

def post(url, req):
    proc = subprocess.run(['curl','-fsSL','--compressed','--max-time','30','-H','Content-Type: application/json','--data-binary','@-',url],input=json.dumps(req).encode(),capture_output=True)
    if proc.returncode: raise RuntimeError((url,proc.returncode,proc.stderr[:200]))
    return proc.stdout

def scan(lo, hi, spec):
    while lo <= hi:
        for retry in range(5):
            try:
                raw = post(SQD,dict(type='evm',fromBlock=lo,toBlock=hi,**spec))
                rows = [json.loads(line) for line in raw.splitlines()]
                assert lo <= rows[-1]['header']['number'] <= hi
                break
            except (ValueError,IndexError,RuntimeError,KeyError,AssertionError):
                if retry==4: raise
                time.sleep(2**retry)
        yield from rows
        lo=rows[-1]['header']['number']+1

def viable(t, block):
    idx=t['transactionIndex']
    status=next(tx['status'] for tx in block['transactions'] if tx['transactionIndex']==idx)
    prefix=list(t['traceAddress'])
    by_path={tuple(a['traceAddress']):a for a in block['traces'] if a['transactionIndex']==idx}
    assert all(tuple(prefix[:n]) in by_path for n in range(len(prefix)+1))
    return status==1 and all(not by_path[tuple(prefix[:n])].get('error') for n in range(len(prefix)+1))

def save(name, obj):
    (OUT/name).write_bytes(gzip.compress(json.dumps(obj,separators=(',',':')).encode(),mtime=0))
def read(name):
    return json.loads(gzip.decompress((OUT/name).read_bytes()))
def window(lo=START, hi=END-1, filename='window.json.gz'):
    if (OUT/filename).exists(): return read(filename)
    spec={'fields':{'block':{'number':True,'timestamp':True,'hash':True},'trace':fields,'transaction':{'transactionIndex':True,'status':True,'hash':True},'stateDiff':dict.fromkeys(['address','key','kind','prev','next','transactionIndex'],True)},'traces':[{'callFrom':[UBI],'callSighash':[GET],'parents':True,'transaction':True},{'callTo':[POH],'callSighash':[DUR],'parents':True,'transaction':True}],'stateDiffs':[{'address':[POH]}]}
    blocks=[]
    for row in scan(lo, hi, spec):
        records=[]
        for t in row.get('traces',[]):
            a=t.get('action',{})
            inp=a.get('input','')
            if a.get('to')!=POH: continue
            if inp[:10] not in (DUR,GET): continue
            if inp[:10]==GET and a.get('from')!=UBI: continue
            if inp[:10]==GET: assert len(inp)==74
            records.append([t['transactionIndex'],t['traceAddress'],inp,viable(t,row),t.get('result',{}).get('output')])
        if records or row.get('stateDiffs') or row['header']['number'] in (lo,hi):
            blocks.append(dict(header=row['header'],calls=records,diffs=row.get('stateDiffs',[])))
    save(filename,blocks)
    return blocks

def archive(addr, data, block):
    req={'id':1,'jsonrpc':'2.0','method':'eth_call','params':[{'to':addr,'data':data},hex(block)]}
    for attempt in range(5):
        try:
            raw = json.loads(post(RPC[attempt%len(RPC)],req))
            if 'result' not in raw: raise RuntimeError(str(raw)[:200])
            return bytes.fromhex(raw['result'][2:])
        except (KeyError,ValueError,RuntimeError):
            if attempt==4: raise
            time.sleep(1+attempt)
def multicall(addrs,block):
    calls=[(POH, bytes.fromhex(selector('getSubmissionInfo(address)')[2:]+'0'*24+addr)) for addr in addrs]
    payload=selector('aggregate((address,bytes)[])')+encode(['(address,bytes)[]'],[calls]).hex()
    raw=archive(MULTICALL,payload,block)
    height,results=decode(['uint256','bytes[]'],raw)
    assert height==block and len(results)==len(addrs)
    out={}
    for addr,res in zip(addrs,results):
        status,timestamp,index,reg,vouch,num=decode(['uint8','uint64','uint64','bool','bool','uint256'],res)
        out[addr]=[timestamp,reg,index]
    return out
if __name__=='__main__':
    window()
    window(END,13_599_999,'window-ext.json.gz')
