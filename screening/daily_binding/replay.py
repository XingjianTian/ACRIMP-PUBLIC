"""Chronological Farcaster binding pilot, one reliable ordered session per strategy.

Run from the repository root with python3 -m screening.daily_binding.replay.
Checkpoint HMAC is a per-session trusted publisher fixture, separate from OP proofs.
"""
import argparse
import csv
import gzip
import hashlib
import hmac
import json
import math
import statistics
import struct
import sys
import time
from array import array
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import auth

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data/raw/farcaster-daily"
OUT = ROOT / "results/farcaster-daily"
FIRST = 111905050
SPLIT = FIRST + 43200
LIMIT = 1 << 20
NOW = time.process_time_ns
U16 = struct.Struct(">H")
U32 = struct.Struct(">I")
POS = struct.Struct(">III")
KEY = b"benchmark-only-independent-publisher-key"
DOMAIN = b"binding-v1:10:0x00000000fc6c5f01fc30151999387bb99a9f489b"
INFINITY = 65535
KINDS = ("repair", "threshold", "incremental", "refetch", "node_points", "stateless")
TUNINGS = {"repair": (4, 16, 64, INFINITY), "threshold": (1, 4, 16, INFINITY),
           "incremental": (1, 4, 16, INFINITY), "refetch": (1, 4, 16, INFINITY),
           "node_points": (INFINITY,), "stateless": (INFINITY,)}


@dataclass(frozen=True)
class Row:
    b: int
    txi: int
    i: int
    tx: str
    kind: str
    q: tuple
    writes: tuple
    truth: tuple

    def version(self):
        return POS.pack(self.b, self.txi, self.i)


def address(value):
    result = bytes.fromhex(value.removeprefix("0x"))
    if len(result) != 20:
        raise ValueError("invalid address")
    return result


def inputs():
    with gzip.open(DATA / "initial.json.gz", "rt") as src:
        initial = {address(k): v for k, v in json.load(src).items()}
    truth = initial.copy()
    rows = []
    with gzip.open(DATA / "trace.jsonl.gz", "rt") as src:
        for line in src:
            r = json.loads(line)
            q = tuple(address(k) for k in r["q"])
            writes = tuple((address(k), int(v)) for k, v in r["writes"])
            pre = tuple(truth.get(k, 0) for k in q)
            if "expected" in r and pre != tuple(r["expected"]):
                raise ValueError(("independent truth mismatch", r, pre))
            rows.append(Row(r["b"], r["txi"], r["i"], r["tx"], r["kind"], q, writes, pre))
            for k, v in writes:
                if v:
                    truth[k] = v
                else:
                    truth.pop(k, None)
    assert rows and all(FIRST <= r.b < FIRST + 129600 for r in rows)
    assert all((a.b,a.txi,a.i) < (b.b,b.txi,b.i) for a,b in zip(rows, rows[1:]))
    return initial, rows


def group(keys):
    out = {}
    for k in keys:
        out.setdefault(k[0], []).append(k)
    return dict(sorted(out.items()))


class NodeMemo:
    """Reliable ordered channel. A 12-bit direct-mapped slot stores one exact digest.

    One sender shadow per client; receivers always reconstruct and authenticate the
    full proof. On bad transport/proof the session must abort and restart cold.
    """
    def __init__(self, enabled):
        self.enabled = enabled
        self.slots = bytearray(4096 * 32 if enabled else 0)
        self.valid = bytearray(4096 if enabled else 0)

    def cost(self):
        return sys.getsizeof(self.slots) + sys.getsizeof(self.valid)

    @staticmethod
    def offset(raw, point):
        if not point:
            return 0
        count = U32.unpack_from(raw, 4)[0]
        offset = 8
        for _ in range(count):
            offset += 5 + auth.KEY_BYTES + raw[offset + 4 + auth.KEY_BYTES]
        return offset

    def encode(self, raw, point=False, dry=False):
        if not self.enabled:
            return raw
        start = self.offset(raw, point)
        n, rem = divmod(len(raw) - start, 32)
        if rem:
            raise ValueError("unaligned node section")
        bits = bytearray((n + 7) // 8)
        chunks = []
        pending = {}
        for i in range(n):
            d = raw[start + i*32:start + (i+1)*32]
            slot = int.from_bytes(d[:2], 'big') & 4095
            loc = slot * 32
            old = pending.get(slot) if slot in pending else (
                self.slots[loc:loc+32] if self.valid[slot] else None)
            if d == old:
                bits[i//8] |= 1 << (i%8)
                chunks.append(U16.pack(slot))
            else:
                chunks.append(d)
                pending[slot] = d
        if not dry:
            for slot, d in pending.items():
                self.valid[slot] = 1
                self.slots[slot*32:slot*32+32] = d
        return U32.pack(start) + raw[:start] + U16.pack(n) + bits + b"".join(chunks)

    def decode(self, wire):
        if not self.enabled:
            return wire
        start = U32.unpack_from(wire)[0]
        head = wire[4:4+start]
        n = U16.unpack_from(wire, 4 + start)[0]
        pos = 6 + start
        bits = wire[pos:pos + (n+7)//8]
        pos += len(bits)
        out = [head]
        for i in range(n):
            if bits[i//8] & (1 << (i%8)):
                slot = U16.unpack_from(wire,pos)[0]
                pos += 2
                if slot > 4095 or not self.valid[slot]:
                    raise ValueError("missing cache reference")
                d = bytes(self.slots[slot*32:slot*32+32])
            else:
                d = wire[pos:pos+32]
                if len(d) != 32:
                    raise ValueError("truncated node")
                pos += 32
                slot = int.from_bytes(d[:2], 'big') & 4095
                self.valid[slot] = 1
                self.slots[slot*32:slot*32+32] = d
            out.append(d)
        if pos != len(wire):
            raise ValueError("trailing node bytes")
        return b"".join(out)


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, size):
        res = self.data[self.pos:self.pos+size]
        if len(res) != size:
            raise ValueError("truncated frame")
        self.pos += size
        return res

    def frame(self):
        return self.take(U32.unpack(self.take(4))[0])

    def done(self):
        if self.pos != len(self.data):
            raise ValueError("unexpected trailing bytes")


def framed(value):
    return U32.pack(len(value)) + value


def key_slot(key):
    return int.from_bytes(key[-2:], "big") & 1023


class Client:
    def __init__(self, kind, param):
        self.kind, self.param = kind, param
        self.memo = NodeMemo(kind != "stateless")
        self.results = bytearray(1024 * self.result_stride if kind != "stateless" else 0)
        self.result_valid = bytearray(1024 if self.results else 0)
        self.last_root = None
        self.pages = [None]*256
        self.roots = [None]*256
        self.hints = [None]*256  # compact untrusted per-shard predicted edits
        self.touch = array('Q', [0])*256
        self.seen = array('I', [0])*256
        self.last = array('Q', [0])*256
        self.reuse = array('d', [0.0])*256
        self.avg_point = array('d', [440.0])*256
        self.t = 0
        self.size = self.memo.cost() + sum(sys.getsizeof(x) for x in (
            self.pages,self.roots,self.hints,self.touch,self.seen,self.last,self.reuse,self.avg_point))
        # Headroom covers client/class instance, fixed scalar state and allocation headers;
        # lists/arrays include their slots, individual retained bytes objects charged below.
        self.size += 8192 + sys.getsizeof(self.results) + sys.getsizeof(self.result_valid)
        self.peak = self.size

    @property
    def result_stride(self):
        return auth.KEY_BYTES + 64 + auth.VALUE_BYTES

    def result_slot(self, k):
        start = key_slot(k)
        for j in range(1024):
            slot = (start+j) & 1023
            if not self.result_valid[slot] or self.results[slot*self.result_stride:slot*self.result_stride+auth.KEY_BYTES] == k:
                return slot
        return start

    def cell(self, k):
        if not self.results:
            return None
        slot = self.result_slot(k)
        pos = slot * self.result_stride
        if not self.result_valid[slot] or self.results[pos:pos+auth.KEY_BYTES] != k:
            return None
        offset = pos + auth.KEY_BYTES
        return (self.results[offset:offset+32], self.results[offset+32:offset+64],
                int.from_bytes(self.results[offset+64:pos+self.result_stride], 'big'))

    def remember(self, k, value, shard, root):
        if self.results:
            slot = self.result_slot(k)
            self.result_valid[slot] = 1
            self.results[slot*self.result_stride:(slot+1)*self.result_stride] = k+shard+root+value.to_bytes(auth.VALUE_BYTES,'big')

    def store(self, i, page, root, hint=None):
        for table, new in ((self.pages,page),(self.roots,root),(self.hints,hint)):
            v = table[i]
            self.size += (sys.getsizeof(new) if new is not None else 0) - (sys.getsizeof(v) if v is not None else 0)
            table[i] = new
        while self.size > LIMIT:
            live = [j for j,v in enumerate(self.pages) if v is not None]
            self.evict(min(live,key=self.touch.__getitem__))
        self.peak = max(self.peak,self.size)

    def evict(self, i):
        for table in (self.pages,self.roots,self.hints):
            v = table[i]
            if v is not None:
                self.size -= sys.getsizeof(v)
                table[i] = None

    def mode(self, s, keys):
        self.seen[s] += 1
        self.touch[s] = self.t
        if self.last[s]:
            interval = self.t - self.last[s]
            self.reuse[s] = (interval if self.reuse[s] == 0 else .75*self.reuse[s] + .25*interval)
        self.last[s] = self.t
        if self.pages[s] is not None:
            return b'C'
        if self.param == INFINITY:
            return b'P'
        if self.kind == "repair":
            # Predict how often the shard will be read within a 256-request horizon.
            # Initial expected raw page = 16 KiB; no lookahead into its actual size.
            repeat = 256/max(1,self.reuse[s]) if self.seen[s] > 1 else 0
            gain = (repeat+len(keys)) * self.avg_point[s]
            admit = gain > 16384 * self.param / 16
        else:
            admit = self.seen[s] >= self.param
        return b'F' if admit else b'P'

    def hint_edits(self, kind, keys, answers):
        # Application can anticipate a move solely from the verified source FID and
        # direction of this two-address request. Never read the true post-call writes.
        low = kind.lower()
        if self.kind not in ("repair","threshold") or len(keys) != 2 or not (
              low.startswith("transfer") or low.startswith("recover")):
            return
        old,new = keys
        if answers[old] == 0 or answers[new] != 0 or old == new:
            return
        for k, v in ((old,0),(new,answers[old])):
            s = k[0]
            if self.pages[s] is not None:
                # Cap candidate work and its counted memory at 32 known edits per shard.
                old=self.hints[s] or b""
                self.store(s,self.pages[s],self.roots[s],old[-31*52:]+k+v.to_bytes(32,'big'))


def response(mode, s, keys, state, history, old_ref, memo):
    if mode == b'P':
        return b'P'+memo.encode(state.point_proof(s,keys),point=True)
    if mode == b'F':
        return b'F'+state.page(s)
    old_page = history.get((s,old_ref))
    if old_page is None:
        return b'F'+state.page(s)
    patch = auth.make_patch(old_page,state.page(s))
    if mode == b'D':
        return b'D'+patch
    # Exact length comparison is a server-side decision. Constructing discarded
    # alternatives and dry-running the node codec are inside the CPU measurement.
    point = state.point_proof(s,keys)
    dry = memo.encode(point,point=True,dry=True)
    lengths = ((len(patch),b'D'),(len(state.page(s)),b'F'),(len(dry),b'P'))
    action = min(lengths)[1]
    if action == b'D':
        return b'D'+patch
    if action == b'F':
        return b'F'+state.page(s)
    return b'P'+memo.encode(point,point=True)


def consume(client, s, keys, root, payload, counters):
    mode, raw = payload[:1],payload[1:]
    if mode == b'P':
        values = auth.verify_points(s,root,keys,client.memo.decode(raw))
        client.avg_point[s] = .75*client.avg_point[s] + .25*len(raw)/len(keys)
    elif mode in (b'D',b'F'):
        page = auth.apply_patch(client.pages[s],raw) if mode == b'D' else raw
        auth.verify_page(s,root,page)
        client.store(s,page,root)
        values = auth.lookup_page(page,keys)
    else:
        raise ValueError("unknown response")
    counters[{b'P':'points',b'F':'pages',b'D':'patches'}[mode]] += 1
    return values


def execute(row, client, server_memo, state, history):
    counters = Counter()
    start = NOW()
    groups = group(row.q)
    client.t += 1
    modes = [client.mode(s,keys) for s,keys in groups.items()]
    token = row.version()
    cells = {k:client.cell(k) for k in row.q}
    exact_groups = {s for s,local in groups.items() if all(cells[k] is not None for k in local)}
    offered = [b'V' if s in exact_groups else m for s,m in zip(groups,modes)]
    same_last = bool(cells) and all(c is not None and c[1]==client.last_root for c in cells.values())
    request = token + bytes([same_last]) + U16.pack(len(row.q)) + b''.join(row.q) + b''.join(offered)
    c1 = NOW()
    req = Reader(request)
    target = req.take(POS.size)
    if target != token:
        raise ValueError("wrong query target")
    last_only = req.take(1) == bytes([1])
    keys = [req.take(auth.KEY_BYTES) for _ in range(U16.unpack(req.take(2))[0])]
    sg = group(keys)
    actions = req.take(len(sg)); req.done()
    root = state.root
    header = token+root+hmac.digest(KEY, DOMAIN+token+root, "sha256")
    accepted_last = last_only and getattr(server_memo,"last_root",None)==root
    server_memo.last_root = root
    first = [header,bytes([accepted_last])]
    if not accepted_last:
        first.append(framed(server_memo.encode(state.top_proof(sg))))
    for (s,local),a in zip(sg.items(),actions):
        if not accepted_last and a not in (ord('C'),ord('V')):
            first.append(framed(response(bytes([a]),s,local,state,history,None,server_memo)))
    packet = b''.join(first)
    s1 = NOW()
    answer = Reader(packet)
    message = answer.take(POS.size + 32)
    mac = answer.take(32)
    if message[:POS.size] != token or not hmac.compare_digest(mac,hmac.digest(KEY,DOMAIN+message,"sha256")):
        raise ValueError("bad signed checkpoint")
    flag = answer.take(1)
    current = message[POS.size:]
    if flag not in (bytes([0]),bytes([1])):
        raise ValueError("invalid cache flag")
    reused = flag == bytes([1])
    if reused and (not same_last or current != client.last_root):
        raise ValueError("cached results not bound to current root")
    roots = ({s:bytes(cells[local[0]][0]) for s,local in groups.items()} if reused else
             auth.verify_top(current,groups,client.memo.decode(answer.frame())))
    values, follow = {}, {}
    for (s,local), action in zip(groups.items(),modes):
        if s in exact_groups:
            if all(cells[k][0]==roots[s] for k in local):
                values.update({k:cells[k][2] for k in local})
                counters['index_result_hit' if reused else 'shard_result_hit'] += 1
                continue
            if action != b'C':
                follow[s] = action
                continue
        if action != b'C':
            values.update(consume(client,s,local,roots[s],answer.frame(),counters))
            continue
        if client.pages[s] is None:
            follow[s] = b'P'
            continue
        if roots[s] == client.roots[s]:
            values.update(auth.lookup_page(client.pages[s],local))
            counters['unchanged'] += 1
            continue
        if client.hints[s] is not None:
            hint = client.hints[s]; candidate = auth.decode_page(client.pages[s])
            for off in range(0,len(hint),52):
                k,v = hint[off:off+20],int.from_bytes(hint[off+20:off+52],'big')
                if v:
                    candidate[k] = v
                else:
                    candidate.pop(k,None)
            raw = auth.encode_page(candidate)
            try:
                auth.verify_page(s,roots[s],raw)
            except ValueError:
                counters['prediction_reject'] += 1
            else:
                client.store(s,raw,roots[s])
                values.update(auth.lookup_page(raw,local))
                counters['prediction_accept'] += 1
                continue
        follow[s] = (b'F' if client.kind=='refetch' else b'D' if client.kind=='incremental' else b'M')
    answer.done()
    nreq,nresp = len(request),len(packet)
    c2=NOW()
    server_extra = client_extra = 0
    if follow:
        # Same reliable session, target and query identified by its execution coordinate.
        more = token + U16.pack(len(follow)) + b''.join(
            bytes([s])+m+(client.roots[s] if m in (b'D',b'M') else b'') for s,m in follow.items())
        ss=NOW()
        parser=Reader(more)
        if parser.take(POS.size)!=token:
            raise ValueError("wrong continuation")
        wire = []
        for _ in range(U16.unpack(parser.take(2))[0]):
            s,m=parser.take(1)[0],parser.take(1)
            if s not in sg or m not in (b'D',b'F',b'M',b'P'):
                raise ValueError("invalid continuation")
            base = parser.take(32) if m in (b'D',b'M') else None
            wire.append(framed(response(m,s,sg[s],state,history,base,server_memo)))
        parser.done()
        payload=b''.join(wire)
        cc=NOW()
        frames=Reader(payload)
        for s in follow:
            values.update(consume(client,s,groups[s],roots[s],frames.frame(),counters))
        frames.done()
        nreq+=len(more);nresp+=len(payload)
        server_extra=cc-ss;client_extra=ss-c2+NOW()-cc
    ts=NOW()
    for k,v in values.items():
        client.remember(k,v,roots[k[0]],current)
    client.last_root = current
    client.hint_edits(row.kind,row.q,values)
    client_extra+=NOW()-ts
    if tuple(values[k] for k in row.q)!=row.truth:
        raise ValueError(("wrong FID",row))
    assert client.size<=LIMIT
    return dict(request_B=nreq,reply_B=nresp,client_ns=c1-start+c2-s1+client_extra,
                server_ns=s1-c1+server_extra,cache_B=client.size, peak_cache_B=client.peak, **counters)


def development_id(kind, param):
    return f"{kind}:{param}"


def round_robin(items, n):
    if n % 2:
        items = list(reversed(items))
    offset=n%len(items)
    return items[offset:]+items[:offset]


def run_group(initial, rows, configs, repeat, cold=False, save_rows=False):
    start=NOW()
    state=auth.State(initial)
    history={}
    for s in range(256):
        history[s,state.shard_root(s)] = state.page(s)
    init_ns=NOW()-start
    ids = list(configs)
    def clients():
        sessions,setup = {},{}
        for name in round_robin(ids,repeat):
            t=NOW()
            client=Client(*configs[name])
            t2=NOW()
            sm=NodeMemo(configs[name][0]!="stateless")
            setup[name]=(t2-t,NOW()-t2)
            sessions[name]=(client,sm)
        return sessions,setup
    sessions,setup=clients()
    metrics={(name,phase):Counter() for name in ids for phase in ("dev","holdout")}
    raw=[]
    reset=False
    for n,row in enumerate(rows):
        phase="dev" if row.b<SPLIT else "holdout"
        if cold and phase=="holdout" and not reset:
            sessions,setup=clients()
            reset=True
        executed={}
        if row.q and (not cold or phase=="holdout"):
            for name in round_robin(ids,(n+repeat)%max(1,2*len(ids))):
                cli,sm=sessions[name]
                executed[name]=execute(row,cli,sm,state,history)
        st=NOW()
        if row.writes:
            state.update(row.writes)
            for s in {k[0] for k,v in row.writes}:
                history[s,state.shard_root(s)]=state.page(s)
        up_ns=NOW()-st
        for name in ids:
            acc=metrics[name,phase]
            acc["common_update_ns"]+=up_ns
            if name not in executed:
                continue
            detail=executed[name]
            peak=detail.pop("cache_B")
            acc["peak_cache_B"]=max(acc["peak_cache_B"],detail.pop("peak_cache_B"))
            acc.update(detail)
            acc["calls"]+=1;acc["keys"]+=len(row.q)
            if save_rows:
                raw.append(dict(regime="cold" if cold else "continuous",strategy=name,phase=phase,
                                block=row.b,txi=row.txi,seq=row.i,tx=row.tx,kind=row.kind,
                                keys=len(row.q),cache_B=peak,common_update_ns=up_ns,**detail))
    output=[]
    for name in ids:
        for phase in ("dev","holdout"):
            if cold and phase=="dev":
                continue
            a=metrics[name,phase]
            # Continuous and cold-client runs both use the same server initialized on day one.
            initialize=init_ns if phase=="dev" else 0
            if (cold and phase=="holdout") or (not cold and phase=="dev"):
                a["client_setup_ns"],a["server_setup_ns"]=setup[name]
                a["client_ns"]+=a["client_setup_ns"]
                a["server_ns"]+=a["server_setup_ns"]
            a["server_session_memo_B"]=sessions[name][1].cost()+1024
            a["packed_historical_page_B"]=sum(len(pg) for pg in history.values())
            total=a["client_ns"]+a["server_ns"]+a["common_update_ns"]+initialize
            output.append(dict(regime="cold" if cold else "continuous",strategy=name,phase=phase,
                               repeat=repeat,init_ns=initialize,day1_index_init_ns=init_ns,
                               bytes=a["request_B"]+a["reply_B"],total_cpu_ns=total,**a))
    return output,raw


def write_csv(path, rows):
    if not rows:
        return
    fields=list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w",newline="") as dst:
        writer=csv.DictWriter(dst,fields); writer.writeheader();writer.writerows(rows)


def main():
    opts=argparse.ArgumentParser()
    opts.add_argument("--repeats",type=int,default=15)
    opts.add_argument("--out",type=Path,default=OUT)
    args=opts.parse_args()
    assert args.repeats>0
    dest=args.out;dest.mkdir(parents=True,exist_ok=True)
    initial,rows=inputs()
    dev=[r for r in rows if r.b<SPLIT]
    grid={development_id(k,p):(k,p) for k in KINDS for p in TUNINGS[k]}
    learn,_=run_group(initial,dev,grid,0)
    learn=[r for r in learn if r["phase"]=="dev"];write_csv(dest/"development.csv",learn)
    # Development bytes then prefer less eager admission on exact byte ties. No CPU
    # or held-out rows used in model selection. Include canonical active controls.
    by_name={r["strategy"]:r["bytes"] for r in learn}
    chosen={k:min(TUNINGS[k],key=lambda p:(by_name[development_id(k,p)],-p)) for k in KINDS}
    (dest/"selection.json").write_text(json.dumps(chosen,indent=2)+"\n")
    print("Development selected",chosen,flush=True)
    configs={k:(k,p) for k,p in chosen.items()}
    for k,p in (("repair",16),("threshold",4),("incremental",1),("refetch",1)):
        if p!=chosen[k]:
            configs[k+"_active"]=(k,p)
    # Policies with exactly the same frozen condition still execute their actual code
    # individually in the timing sample; numerical equality of bytes is meaningful.
    all_stats=[];all_rows=[]
    for rep in range(args.repeats):
        stats,raw=run_group(initial,rows,configs,rep,save_rows=rep==0)
        all_stats.extend(stats);all_rows.extend(raw)
        if rep==0:
            cold_stats,cold_raw=run_group(initial,rows,configs,rep,cold=True,save_rows=True)
            all_stats.extend(cold_stats);all_rows.extend(cold_raw)
            write_csv(dest/"per-query.csv",all_rows)
        write_csv(dest/"repeats.csv",all_stats)
        print(f"round {rep+1}/{args.repeats}",flush=True)
    summary=[]
    for (reg,name,phase) in sorted({(r["regime"],r["strategy"],r["phase"]) for r in all_stats}):
        records=[r for r in all_stats if r["regime"]==reg and r["strategy"]==name and r["phase"]==phase]
        assert len({r["bytes"] for r in records})==1
        fields=["bytes","request_B","reply_B","calls","keys","peak_cache_B","pages","patches","points",
                "unchanged","prediction_accept","prediction_reject","index_result_hit","shard_result_hit"]
        counts={k:records[0].get(k,0) for k in fields}
        cpu={k.replace("_ns","_ms"):statistics.median(r.get(k,0) for r in records)/1e6 for k in
             ("total_cpu_ns","client_ns","server_ns","common_update_ns","init_ns","day1_index_init_ns","client_setup_ns","server_setup_ns")}
        summary.append(dict(regime=reg,strategy=name,phase=phase,n=len(records),**counts,**cpu))
    write_csv(dest/"summary.csv",summary)
    print("Completed",dest,flush=True)


if __name__=="__main__":
    main()
