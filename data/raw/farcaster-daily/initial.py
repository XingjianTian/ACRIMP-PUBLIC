"""Rebuild Farcaster idOf at the last block before the daily pilot."""
import gzip
import json
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
URL = 'https://mainnet.optimism.io'
CONTRACT = '0x00000000fc6c5f01fc30151999387bb99a9f489b'
START, TAIL, END = 111816351, 111897737, 111905049
END_HASH = '0xe2f9bedc6d1fa5b8d2b547731e7e907fd8c12e9cfaf7bf7010169264e24d4d2c'
NEUTRAL_TOPICS = {
    '0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0',
    '0xd8ad954fe808212ab9ed7139873e40807dff7995fe36e3d6cdeb8fa00fcebf10',
    '0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258',
    '0x306b123921c19a8629c68977f4dfea9ef9d5a6dedfafcd0d4a70ac6c9b763ac2',
    '0x38d16b8cac22d99fc7c124b9cd0de2d3fa1faef420bfe791d8c362d765e22700',
    '0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa',
    '0xe4a25c0c2cbe89d6ad8b64c61a7dbdd20d1f781f6023f1ab94ebb7fe0aef6ab8',
    '0x562044dce594b5c0ac495e6cf3717dbef4dcc96bf978ff452457bfccd68a4eed',
}
REGISTER = '0xf2e19a901b0748d8b08e428d0468896a039ac751ec4fec49b44b7b9c28097e45'
RESET = '0x8b4b4c6da5b89da518fb865149e01ad2863b48861a8b952e11645f663959fa70'
TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
ZERO = '0x' + '00' * 20

def rpc(method, args):
    req = json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=args))
    raw = subprocess.check_output(['curl', '-fsSL', '--compressed', '--retry', '2', '--max-time', '25',
        '-H', 'Content-Type: application/json', '--data', req, URL])
    return json.loads(raw)

def compact_log(row):
    assert row['address'].lower() == CONTRACT and not row['removed']
    return [int(row['blockNumber'],16), int(row['logIndex'],16), row['transactionHash'], row['topics'], row['data']]

def pull(span):
    lo, hi = span
    result = rpc('eth_getLogs', [dict(address=CONTRACT, fromBlock=hex(lo), toBlock=hex(hi))])
    if 'result' not in result or len(result['result']) >= 10000:
        assert lo < hi, result.get('error')
        mid = (lo+hi)//2
        return pull((lo,mid)) + pull((mid+1,hi))
    return [compact_log(x) for x in result['result']]

def logs():
    store = HERE/'initial-source-logs.json.gz'
    if not store.exists():
        spans = [(lo, min(lo+509,END)) for lo in range(START,END+1,510)]
        with ThreadPoolExecutor(5) as pool:
            rows = [row for batch in pool.map(pull,spans) for row in batch]
        store.write_bytes(gzip.compress(json.dumps(rows,separators=(',',':')).encode(),mtime=0))
    for row in json.loads(gzip.decompress(store.read_bytes())):
        assert START <= row[0] <= END
        yield row

def address(topic):
    assert topic[:26]=='0x'+'0'*24
    return '0x'+topic[-40:]

def main():
    by_key, by_fid, reset_addresses = {}, {}, []
    counts, tail_counts = Counter(), Counter()
    previous = (START-1,-1)
    for height,index,tx,topics,data in logs():
        assert (height,index)>previous
        previous=(height,index)
        event=topics[0]
        counts[event]+=1
        if height>=TAIL: tail_counts[event]+=1
        if event==REGISTER:
            a, fid = address(topics[1]), int(topics[2],16)
            assert a not in by_key and fid not in by_fid and fid>0
            by_key[a], by_fid[fid] = fid,a
        elif event==RESET:
            fid=int(topics[1],16)
            a=by_fid.pop(fid,None)
            if a is not None:
                assert by_key.pop(a)==fid
                reset_addresses.append(a)
            else:
                assert ZERO not in by_key
        elif event==TRANSFER:
            old,new,fid=address(topics[1]),address(topics[2]),int(topics[3],16)
            assert by_fid[fid]==old and by_key.pop(old)==fid and new not in by_key
            by_key[new],by_fid[fid]=fid,new
        else:
            assert event in NEUTRAL_TOPICS, (height,tx,event)
    assert len(by_fid)==len(by_key)==193791
    encoded = json.dumps(by_key,separators=(',',':'),sort_keys=True).encode()
    (HERE/'initial.json.gz').write_bytes(gzip.compress(encoded,mtime=0))
    print('state ready',len(by_key),'resets',len(reset_addresses),flush=True)
    keys=sorted(by_key)
    picks = sorted(set([keys[(j*(len(keys)-1))//16] for j in range(17)] + reset_addresses + [ZERO]))
    def check(key):
        data='0xd94fe832'+key[2:].zfill(64)
        raw=rpc('eth_call', [dict(to=CONTRACT,data=data), hex(END)])['result']
        assert int(raw,16)==by_key.get(key,0), (key,raw,by_key.get(key))
        return dict(address=key,fid=int(raw,16))
    with ThreadPoolExecutor(6) as pool:
        checks=list(pool.map(check,picks))
    b=rpc('eth_getBlockByNumber',[hex(END),False])['result']
    assert b['hash']==END_HASH
    report=dict(chain=10,contract=CONTRACT,initial_block=END,block_hash=b['hash'],native_state_root=b['stateRoot'],
        keys=len(by_key),source='Canonical registry logs from deployment through block end, inclusive. Historical eth_call is an absence/presence spot-check, not an independently verified state proof.',
        source_spans=[dict(start=START,end=END,file='initial-source-logs.json.gz')],
        event_counts=counts,tail_counts=tail_counts,reset_keys=reset_addresses,historical_checks=checks)
    (HERE/'initial-audit.json').write_text(json.dumps(report,indent=2)+'\n')
    print('audit saved',len(checks),'historical calls',flush=True)

if __name__=='__main__':
    main()
