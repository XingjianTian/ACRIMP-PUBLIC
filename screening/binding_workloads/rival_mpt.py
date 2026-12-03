"""Optional, actual py-trie MPT benchmark; cold verified content-addressed cache."""
import argparse
from collections import Counter
from dataclasses import dataclass
import gzip
import hmac
import json
import time
import sys

from eth_hash.auto import keccak
import rlp
from trie import HexaryTrie
from trie.utils.nodes import compute_leaf_key, compute_extension_key
from trie.utils.nibbles import bytes_to_nibbles
from . import bench, full90, native_full, sparse_check
from screening.daily_binding import replay as r

DOMAIN = r.DOMAIN + b'/mpt-v1'
SLOTS = 1760
MAX_NODE = 550


def integer(v):
    return v.to_bytes(max(1,(v.bit_length()+7)//8),'big')


def bulk(mapping):
    """Linear construction of the same canonical RLP MPT as sequential sets."""
    db = {}
    inp = [(bytes_to_nibbles(k),integer(v)) for k,v in sorted(mapping.items())]

    def build(lo,hi,depth):
        first = inp[lo][0]
        if hi-lo==1:
            node = [compute_leaf_key(first[depth:]),inp[lo][1]]
        else:
            last = inp[hi-1][0]
            end = depth
            while first[end]==last[end]:
                end += 1
            if end>depth:
                node = [compute_extension_key(first[depth:end]),build(lo,hi,end)]
            else:
                node = [b'']*17
                a=lo
                while a<hi:
                    branch=inp[a][0][depth]
                    b=a+1
                    while b<hi and inp[b][0][depth]==branch:
                        b+=1
                    node[branch]=build(a,b,depth+1)
                    a=b
        encoded = rlp.encode(node)
        if len(encoded)<32 and depth:
            return node
        digest=keccak(encoded)
        db[digest]=encoded
        return digest

    if not inp:
        return HexaryTrie(db)
    return HexaryTrie(db, build(0,len(inp),0))


class Cache:
    """Server only tracks tags; client also retains the preimage of every tag."""
    def __init__(self, server=False):
        self.tags = bytearray(SLOTS*32)
        self.used = bytearray(SLOTS)
        self.nodes = None if server else bytearray(SLOTS*MAX_NODE)
        self.lengths = None if server else bytearray(SLOTS*2)

    def slot(self,d):
        return int.from_bytes(d[:2],'big') % SLOTS

    def __contains__(self,d):
        i=self.slot(d)
        return self.used[i] and self.tags[i*32:i*32+32]==d

    def __getitem__(self,d):
        i=self.slot(d)
        if d not in self:
            raise KeyError(d)
        size=r.U16.unpack_from(self.lengths,i*2)[0]
        return bytes(self.nodes[i*MAX_NODE:i*MAX_NODE+size])

    def put(self,d,node):
        if len(node)>MAX_NODE:
            raise ValueError('node exceeds cache slot capacity')
        i=self.slot(d)
        self.used[i]=1
        self.tags[i*32:i*32+32]=d
        if self.nodes is not None:
            self.nodes[i*MAX_NODE:i*MAX_NODE+len(node)]=node
            r.U16.pack_into(self.lengths,i*2,len(node))


class Prove:
    def __init__(self,db,mirror):
        self.db,self.mirror,self.missing = db,mirror,{}
    def __getitem__(self,d):
        raw=self.db[d]
        if d not in self.mirror:
            self.missing[d]=raw
        return raw


class Verify:
    def __init__(self,cache,new):
        self.cache,self.new=cache,new
    def __getitem__(self,d):
        return self.new[d] if d in self.new else self.cache[d]


def exchange(row,trie,client,server):
    t=r.NOW()
    request=row.version()+r.U16.pack(len(row.q))+b''.join(row.q)
    s=r.NOW()
    reader=r.Reader(request)
    pos=reader.take(r.POS.size)
    n=r.U16.unpack(reader.take(2))[0]
    keys=[reader.take(20) for _ in range(n)]
    reader.done()
    access=Prove(trie.db,server)
    source=HexaryTrie(access,trie.root_hash)
    for key in keys:
        source.get(key)
    header=pos+trie.root_hash
    packet=(header+hmac.digest(r.KEY,DOMAIN+header,'sha256')+
            r.U16.pack(len(access.missing))+
            b''.join(r.U16.pack(len(node))+node for node in access.missing.values()))
    for d,node in access.missing.items():
        server.put(d,node)
    c=r.NOW()
    reply=r.Reader(packet)
    msg=reply.take(r.POS.size+32)
    if msg[:r.POS.size]!=row.version() or not hmac.compare_digest(
            reply.take(32),hmac.digest(r.KEY,DOMAIN+msg,'sha256')):
        raise ValueError('bad MPT checkpoint')
    new={}
    for _ in range(r.U16.unpack(reply.take(2))[0]):
        node=reply.take(r.U16.unpack(reply.take(2))[0])
        new[keccak(node)]=node
    reply.done()
    verifier=HexaryTrie(Verify(client,new),msg[r.POS.size:])
    values=tuple(int.from_bytes(verifier.get(k),'big') for k in row.q)
    for d,node in new.items():
        client.put(d,node)
    e=r.NOW()
    if values!=row.truth:
        raise ValueError(('MPT answers differ from independent replay',row))
    return dict(request_B=len(request),reply_B=len(packet),client_ns=s-t+e-c,
                server_ns=c-s,nodes=len(new),calls=1,keys=n)


def selfcheck():
    mapping={i.to_bytes(20,'big'):i+1 for i in range(192)}
    expected=HexaryTrie({})
    for k,v in mapping.items():
        expected.set(k,integer(v))
    trie=bulk(mapping)
    assert trie.root_hash==expected.root_hash
    client,server=Cache(),Cache(True)
    keys=(bytes(20),bytes.fromhex('ff'*20))
    row=r.Row(1,0,0,'','lookup',keys,(),(1,0))
    cold=exchange(row,trie,client,server)
    warm=exchange(row,trie,client,server)
    assert cold['nodes'] and warm['nodes']==0
    try:
        exchange(row,trie,Cache(),server)
    except KeyError:
        pass
    except Exception as exc:
        from trie.exceptions import MissingTrieNode
        if not isinstance(exc,MissingTrieNode):
            raise
    else:
        raise AssertionError('missing witness accepted')


@dataclass(frozen=True)
class NativeRow(r.Row):
    tentative: tuple
    undo: tuple


def native_rows():
    for day in range(90):
        data=native_full.NEW/'decoded'
        audit=data/f'{day:02}-audit.json'
        path=data/f'{day:02}-reads.jsonl.gz'
        while not (path.exists() and audit.exists()):
            time.sleep(2)
        n=0
        with gzip.open(path,'rt') as source:
            for line in source:
                d=json.loads(line)
                def edits(name):
                    return tuple((r.address(k),v) for k,v in d.get(name,()))
                yield NativeRow(d['b'],d['txi'],d['i'],d['tx'],d['kind'],
                            tuple(map(r.address,d['q'])),
                            edits('writes'),tuple(d['expected']),edits('tentative'),edits('undo'))
                n+=1
        assert n==json.loads(audit.read_text())['query_count']


def run(label,seed,start,rows):
    before=r.NOW()
    trie=bulk(start)
    build=r.NOW()-before
    before=r.NOW()
    client,server=Cache(),Cache(True)
    setup=r.NOW()-before
    size=sum(sys.getsizeof(v) for v in vars(client).values())+8192
    assert size<=r.LIMIT
    tally={}
    for row in rows:
        period=(row.b-full90.FIRST)//(30*43200)+1 if label in ('90d','native90') else 1
        acc=tally.setdefault(period,Counter())
        if row.q:
            acc.update(exchange(row,trie,client,server))
        tentative=getattr(row,'tentative',())
        undo=getattr(row,'undo',())
        if row.writes or tentative or undo:
            before=r.NOW()
            for k,v in (*row.writes,*tentative,*undo):
                if v:
                    trie.set(k,integer(v))
                else:
                    trie.delete(k)
            acc.update(writes=int(bool(row.writes)),key_writes=len(row.writes),
                       tentative_keys=len(tentative),undo_keys=len(undo),update_ns=r.NOW()-before)
        if row.q and acc['calls']%1000==0:
            print(label,seed,period,acc['calls'],flush=True)
    output=[]
    for period,acc in tally.items():
        init=build+setup if period==1 else 0
        output.append(dict(workload=label,period=period,seed=seed,cache_B=size,build_ns=build if period==1 else 0,
                           setup_ns=setup if period==1 else 0,
                           total_ns=init+acc['update_ns']+acc['client_ns']+acc['server_ns'],
                           bytes=acc['request_B']+acc['reply_B'],**acc))
    bench.write_csv(full90.OUT/f'rival-mpt-{label}-{seed}.csv',output)
    print(label,seed,'DONE',sum(x['bytes'] for x in output),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('workload',choices=['old','90d','natural','native90','test']); p.add_argument('--seed',type=int)
    args=p.parse_args()
    selfcheck()
    if args.workload=='test':
        sys.exit()
    if args.workload=='native90':
        run('native90',0,full90.initial(),native_rows())
    elif args.workload=='90d':
        seed=args.seed or full90.MAIN_SEED
        base=full90.initial()
        run('90d',seed,base,full90.rows(base.copy(),seed))
    else:
        source,old=r.inputs()
        if args.workload=='natural':
            run('natural',0,source,old)
        else:
            snap=bench.split_state(source,old)
            for seed in ([args.seed] if args.seed else sparse_check.SEEDS):
                rows,_=bench.schedule_inputs(source,old,sparse_check.CASE,seed,8,False)
                run('old',seed,snap,rows)
