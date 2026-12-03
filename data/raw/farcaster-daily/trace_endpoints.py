"""Cross-check both block boundaries for all touched keys via non-mutating OP archive calls."""
import collections
import concurrent.futures
import gzip
import json
from trace_fetch import HERE, LO, HI, REG, rpc

MULTICALL = '0xca11bde05977b3631167028862be2a173976ca11'


def word(n):
    return n.to_bytes(32,'big')


def get_values(block, addrs):
    # ABI aggregate3((address,bool,bytes)[]) ; tuples contain allowFailure=false.
    records=[]
    for a in addrs:
        args=bytes.fromhex('d94fe832')+word(int(a,16))
        records.append(word(int(REG,16))+word(0)+word(96)+word(len(args))+args.ljust(64,b'\0'))
    offsets=[word(32*len(records)+i*len(rec)) for i,rec in enumerate(records)]
    args=word(32)+word(len(records))+b''.join(offsets)+b''.join(records)
    out=bytes.fromhex(rpc('eth_call',[{'to':MULTICALL,'data':'0x82ad56cb'+args.hex()},hex(block)])[2:])
    read=lambda n:int.from_bytes(out[n:n+32],'big')
    start=read(0)
    assert read(start)==len(records)
    result=[]
    for i in range(len(records)):
        item=start+32+read(start+32*(i+1))
        assert read(item)==1
        buf=item+read(item+32)
        assert read(buf)==32
        result.append(read(buf+32))
    return result


def main():
    rows=[json.loads(l) for l in gzip.open(HERE/'trace.jsonl.gz')]
    addresses=sorted({a for r in rows for a in r['q']})
    state=json.load(gzip.open(HERE/'initial.json.gz'))
    before=[state.get(a,0) for a in addresses]
    for r in rows:
        for a,v in r['writes']:
            state[a]=v
    after=[state.get(a,0) for a in addresses]
    jobs=[(b,addresses[i:i+32]) for b in [LO-1,HI] for i in range(0,len(addresses),32)]
    actual=collections.defaultdict(list)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        for (b,keys),values in zip(jobs,pool.map(lambda j:get_values(*j),jobs)):
            actual[b].extend(values)
    assert actual=={LO-1:before,HI:after}
    result={'contract':REG,'multicall':MULTICALL,'blocks':[LO-1,HI],'addresses':addresses,'before':before,'after':after}
    (HERE/'trace-endpoints.json.gz').write_bytes(gzip.compress(json.dumps(result,separators=(',',':')).encode(),mtime=0))
    print(len(addresses),'addresses checked at both boundaries')

if __name__=='__main__':main()
