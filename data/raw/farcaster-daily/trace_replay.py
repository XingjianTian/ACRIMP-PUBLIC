"""Translate observed registry call frames into ordered idOf reads and committed writes."""
import collections
import gzip
import json
from itertools import groupby
from pathlib import Path

HERE = Path(__file__).resolve().parent
METHODS = {
    '0xd94fe832':'idOf', '0x32faac70':'verifyFidSignature', '0xaa677354':'register',
    '0x2a42ede3':'recover', '0x16f72842':'transferFor', '0xbe45fd62':'transfer',
    '0x9cbef8dc':'changeRecoveryAddressFor', '0xf1f0b224':'changeRecoveryAddress',
    '0x00bf26f4':'TRANSFER_TYPEHASH', '0x7ecebe00':'nonces','0x4980f288':'hashTypedDataV4'
}
REGISTER='0xf2e19a901b0748d8b08e428d0468896a039ac751ec4fec49b44b7b9c28097e45'
TRANSFER='0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
RECOVER='0xf6891c84a6c6af32a6d052172a8acc4c631b1d5057ffa2bc1da268b6938ea2da'
CHANGE='0x8e700b803af43e14651431cd73c9fe7d11b131ad797576a70b893ce5766f65c3'


def address(word):
    assert len(word.removeprefix('0x'))==64 and int(word,16)<2**160
    return '0x'+word[-40:]


def decode(blocks,logs,state):
    events=collections.defaultdict(collections.deque)
    for event in logs:
        assert not event['removed']
        events[event['transactionHash']].append(event)
    rows=[]
    methods=collections.Counter()
    errs=collections.Counter()
    direct_checks=0
    sig_pos=0
    for b in blocks:
        txs={t['transactionIndex']:t for t in b['transactions']}
        frames=sorted(b['traces'],key=lambda f:(f['transactionIndex'],f['traceAddress']))
        for txi,group in groupby(frames,key=lambda f:f['transactionIndex']):
            tx=txs[txi]['hash']
            tx_events=events[tx]
            group=list(group)
            paths=[tuple(f['traceAddress']) for f in group]
            # Distinct, non-nested registry calls allow frame-order replay without return-point ambiguity.
            assert len(set(paths))==len(paths) and not any(a==b[:len(a)] for i,a in enumerate(paths) for b in paths[i+1:])
            for i,frame in enumerate(group):
                act=frame['action']
                name=METHODS[act['input'][:10]]
                error=frame.get('error')
                output=frame['result']['output']
                methods[name]+=1
                words=[act['input'][pos:pos+64] for pos in range(10,len(act['input']),64)]
                if name in ('TRANSFER_TYPEHASH','nonces','hashTypedDataV4'):
                    assert error is None
                    continue
                if name in ('recover','transferFor'):
                    q=[address(words[0]),address(words[1])]
                elif name=='transfer':
                    q=[act['from'],address(words[0])]
                elif name=='changeRecoveryAddress':
                    q=[act['from']]
                else:
                    q=[address(words[0])]
                expected=[state.get(a,0) for a in q]
                writes=[]
                logids=[]
                def take(sig):
                    e=tx_events.popleft()
                    assert e['topics'][0]==sig and int(e['transactionIndex'],16)==txi and int(e['blockNumber'],16)==b['header']['number']
                    logids.append(int(e['logIndex'],16))
                    return e['topics']
                if error:
                    # This error is issued only after both idOf guards in recover().
                    assert name=='recover' and error=='execution reverted' and output=='0x8baa579f' and expected[0] and expected[1]==0
                    errs[name+':InvalidSignature']+=1
                elif name=='idOf':
                    assert int(output,16)==expected[0]
                    direct_checks+=1
                elif name=='verifyFidSignature':
                    valid=int(output,16)
                    assert valid in (0,1)
                    if valid:
                        assert expected[0]==int(words[1],16)
                        sig_pos+=1
                else:
                    # Every successful mutating call has all its matching LOGs in the OP receipt census;
                    # this also detects successful inner writes reverted by a failed ancestor.
                    assert txs[txi]['status']==1
                    if name=='register':
                        topics=take(REGISTER)
                        fid=int(topics[2],16)
                        assert expected==[0] and fid==int(output,16) and address(topics[1])==q[0]
                        writes=[[q[0],fid]]
                    elif name in ('recover','transfer','transferFor'):
                        if name=='recover':
                            recovered=take(RECOVER)
                        topics=take(TRANSFER)
                        if name=='recover':
                            assert recovered[1:]==topics[1:]
                        fid=int(topics[3],16)
                        assert [address(t) for t in topics[1:3]]==q and expected==[fid,0]
                        writes=[[q[1],fid],[q[0],0]]
                    else:
                        assert name in ('changeRecoveryAddress','changeRecoveryAddressFor')
                        topics=take(CHANGE)
                        assert int(topics[1],16)==expected[0]
                for a,v in writes:
                    if v:
                        state[a]=v
                    else:
                        del state[a]
                rows.append(dict(b=b['header']['number'],ts=b['header']['timestamp'],txi=txi,tx=tx,i=i,
                                 path=frame['traceAddress'],kind=name+('Reverted' if error else ''),
                                 q=q,expected=expected,writes=writes,log_indices=logids))
            assert not tx_events,tx
    assert not any(events.values()), 'receipt event missing its call frame'
    return rows,dict(frame_counts=methods,reverts=errs,direct_getter_output_checks=direct_checks,positive_signature_checks=sig_pos)


def main():
    initial=json.load(gzip.open(HERE/'initial.json.gz'))
    count0=len(initial)
    blocks=[json.loads(line) for line in gzip.open(HERE/'call-census.jsonl.gz')]
    logs=json.load(gzip.open(HERE/'trace-logs.json.gz'))
    rows,report=decode(blocks,logs,initial)
    (HERE/'trace.jsonl.gz').write_bytes(gzip.compress(b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in rows),mtime=0))
    report.update(unique_transactions=len({r['tx'] for r in rows}),rows=len(rows),questions=sum(len(r['q']) for r in rows),log_entries=len(logs),
                  total_frames=sum(report['frame_counts'].values()),positive_keys=sum(bool(v) for r in rows for v in r['expected']),
                  updates=sum(bool(r['writes']) for r in rows),distinct_queries=len({k for r in rows for k in r['q']}),
                  initial_keys=count0,final_keys=len(initial),blocks=[111905050,112034649])
    (HERE/'trace-audit.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    main()
