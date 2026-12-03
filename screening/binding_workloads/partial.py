"""Single-round partial point-proof reuse within mixed-hit shards.

Same protocol as daily_binding.replay.execute with one extra request action H.
An H offer carries a previously checked shard root and a bitmap covering the
request order within that shard. Neither a server skip nor a cached FID is
accepted until that root verifies against the signed target coordinate.
"""
from collections import Counter
import argparse
import concurrent.futures
import csv
import hmac
from screening.daily_binding import auth, replay
from screening.daily_binding.replay import (
    NOW, POS, U16, KEY, DOMAIN, LIMIT, Reader, framed, group, response, consume,
)
from screening.binding_workloads import bench, policies, schedules

OUT = replay.ROOT / 'results' / 'binding-workloads'
SEEDS = (211, 307, 401)
CONFIGS = {'points': ('points', 65535), 'threshold8': ('q_threshold', 8)}

def make_offer(keys, cells):
    counts = Counter(bytes(cells[k][0]) for k in keys if cells[k] is not None)
    if not counts:
        return None
    root, count = max(counts.items(), key=lambda entry: entry[1])
    if count < 2 or count == len(keys):
        return None
    mask = bytearray((len(keys)+7)//8)
    for i,k in enumerate(keys):
        if cells[k] is not None and cells[k][0] == root:
            mask[i//8] |= 1 << (i%8)
    return root + mask

def partition(keys, hint):
    root, bits = hint[:32], hint[32:]
    if len(root) != 32 or len(bits) != (len(keys)+7)//8:
        raise ValueError('invalid offer length')
    if len(keys)%8 and bits[-1] >> (len(keys)%8):
        raise ValueError('invalid trailing bits')
    known,missing = [],[]
    for i,k in enumerate(keys):
        (known if (bits[i//8] >> (i%8)) & 1 else missing).append(k)
    if len(known) < 2 or not missing:
        raise ValueError('invalid partial group')
    return known, missing

def execute_partial(row, client, server_memo, state, history):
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
    partial = {}
    for i, ((s, local), offer) in enumerate(zip(groups.items(), offered)):
        if offer == b'P' and len(local) >= 3:
            hint = make_offer(local, cells)
            if hint:
                partial[s] = hint
                offered[i] = b'H'
    request = token + bytes([same_last]) + U16.pack(len(row.q)) + b''.join(row.q) + b''.join(offered) + b''.join(partial.values())
    c1 = NOW()
    req = Reader(request)
    target = req.take(POS.size)
    if target != token:
        raise ValueError("wrong query target")
    last_only = req.take(1) == bytes([1])
    keys = [req.take(20) for _ in range(U16.unpack(req.take(2))[0])]
    sg = group(keys)
    actions = req.take(len(sg))
    offered_subsets = {}
    for (s, local), action in zip(sg.items(), actions):
        if action == ord('H'):
            hint = req.take(32 + (len(local)+7)//8)
            offered_subsets[s] = hint
    req.done()
    root = state.root
    header = token+root+hmac.digest(KEY, DOMAIN+token+root, "sha256")
    accepted_last = last_only and getattr(server_memo,"last_root",None)==root
    server_memo.last_root = root
    first = [header,bytes([accepted_last])]
    if not accepted_last:
        first.append(framed(server_memo.encode(state.top_proof(sg))))
    for (s,local),a in zip(sg.items(),actions):
        if a == ord('H'):
            hint = offered_subsets[s]
            known, missing = partition(local, hint)
            if hint[:32] == state.shard_root(s):
                local = missing
            a = ord('P')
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
        if s in partial:
            counters['partial_offers'] += 1
            hint = partial[s]
            if hint[:32] == roots[s]:
                known, missing = partition(local, hint)
                if not all(cells[k] is not None and cells[k][0] == roots[s] for k in known):
                    raise ValueError('uncertified cached result')
                values.update({k: cells[k][2] for k in known})
                local = missing
                counters['reused_keys'] += len(known)
            else:
                counters['root_mismatches'] += 1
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


def run_cell(initial, rows, seed, name, rep, configs):
    start = NOW()
    state = auth.State(initial)
    history = {(s,state.shard_root(s)):state.page(s) for s in range(256)}
    init = NOW()-start
    sessions={}
    metrics={}
    for label, args in configs.items():
        for variant, run in [('base',replay.execute),('partial', execute_partial)]:
            st=NOW()
            cli=policies.make_client(*args); c=NOW()
            memo=replay.NodeMemo(True); end=NOW()
            sessions[label,variant] = cli, memo, run
            metrics[label,variant] = Counter(index_init_ns=init,client_ns=c-st,server_ns=end-c)
    all_ids = list(sessions)
    for i,row in enumerate(rows):
        if row.q:
            offset=(i+rep)%len(all_ids)
            for key in all_ids[offset:]+all_ids[:offset]:
                cli,memo,run=sessions[key]
                data=run(row,cli,memo,state,history)
                assert data['peak_cache_B']<=LIMIT
                peak=data.pop('peak_cache_B')
                data.pop('cache_B')
                metrics[key].update(data)
                metrics[key]['peak_bytes']=max(metrics[key]['peak_bytes'],peak)
                metrics[key]['calls']+=1
                metrics[key]['keys']+=len(row.q)
        start=NOW()
        state.update(row.writes)
        for prefix in {k[0] for k,v in row.writes}:
            history[prefix,state.shard_root(prefix)]=state.page(prefix)
        cost=NOW()-start
        for m in metrics.values():
            m['update_ns']+=cost
    return [dict(seed=seed,case=name,rep=rep,policy=k,variant=v,
                 bytes=m['request_B']+m['reply_B'],total_ns=sum(m[a] for a in (
                 'client_ns','server_ns','index_init_ns','update_ns')),**m)
            for (k,v),m in metrics.items()]

def init_worker():
    global SOURCE,ROWS,SNAPSHOT
    SOURCE,ROWS=replay.inputs()
    SNAPSHOT=bench.split_state(SOURCE,ROWS)

def job(params):
    seed,case,n,configs=params
    if case=='rich-matched-mixed16':
        schedule=schedules.make_matched_schedule(SOURCE,ROWS,'mixed16',seed)
        rows=[row for row in schedule if row.b>=replay.SPLIT]
    else:
        rows,_=bench.schedule_inputs(SOURCE,ROWS,case,seed,1,False)
    return [r for rep in range(n) for r in run_cell(SNAPSHOT,rows,seed,case,rep,configs)]

def compare_competitors(params):
    seed,case,_,_=params
    rows,_=bench.schedule_inputs(SOURCE,ROWS,case,seed,1,False)
    with (OUT/'partial-matrix.csv').open() as f:
        cap=min(int(r['bytes']) for r in csv.DictReader(f)
                if r['variant']=='base' and r['case']==case and int(r['seed'])==seed)
    state=auth.State(SNAPSHOT)
    history={(s,state.shard_root(s)):state.page(s) for s in range(256)}
    sessions={label:(policies.make_client(*args),replay.NodeMemo(True))
              for label,args in bench.ALL_CONFIGS.items()}
    totals=Counter()
    calls=Counter()
    for row in rows:
        if row.q:
            for label,(cli,memo) in sessions.items():
                # Nonnegative byte increments certify dominated strategies at this prefix.
                if totals[label]>cap:
                    continue
                data=replay.execute(row,cli,memo,state,history)
                assert data['peak_cache_B']<=LIMIT
                totals[label]+=data['request_B']+data['reply_B']
                calls[label]+=1
        if row.writes:
            state.update(row.writes)
            for prefix in {k[0] for k,_ in row.writes}:
                history[prefix,state.shard_root(prefix)]=state.page(prefix)
    n=sum(bool(r.q) for r in rows)
    return [dict(seed=seed,case=case,policy=label,bytes_or_lower_bound=totals[label],
                 evaluated_calls=calls[label],total_calls=n,complete=int(calls[label]==n),
                 cutoff_bytes=cap) for label in sessions]

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--mode',choices=['matrix','confirm','competitors','rich'],required=True)
    p.add_argument('--workers',type=int,default=2)
    args=p.parse_args()
    # Confirmation cells are fixed before any matrix results are read.
    if args.mode in ('matrix','competitors'):
        cases=[f'q{size}-s{spread}-r{reuse}' for size in [32,128]
               for spread in [1,8,'global'] for reuse in [0,75]]
        jobs=[(seed,name,1,CONFIGS) for seed in SEEDS for name in cases]
    elif args.mode=='rich':
        jobs=[(seed,'rich-matched-mixed16',3,{'threshold32':('q_threshold',32)})
              for seed in [41,73,101]]
    else:
        jobs=[(seed,name,7,CONFIGS) for seed in SEEDS
              for name in ['q32-s8-r75','q128-sglobal-r75']]
    results=[]
    with concurrent.futures.ProcessPoolExecutor(args.workers,initializer=init_worker) as pool:
        for rows in pool.map(compare_competitors if args.mode=='competitors' else job,jobs):
            results.extend(rows)
            print(rows[0]['case'],rows[0]['seed'],flush=True)
    replay.write_csv(OUT/f'partial-{args.mode}.csv', results)
if __name__=='__main__':
    main()
