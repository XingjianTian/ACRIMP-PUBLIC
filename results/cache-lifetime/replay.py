"""python (PYTHONPATH=.): replay.py --rep 0 [--ttl 0 1 3 7]. Time is trace time."""
import argparse
import csv
import gzip
import json
from collections import Counter, defaultdict
from contextlib import ExitStack
from hashlib import file_digest, sha256
from pathlib import Path
from time import process_time_ns as now
from types import SimpleNamespace
from unittest.mock import patch

from screening.daily_binding import replay as r
from screening.binding_workloads import adaptive_fused, compact_audit, compact_router, fresh72_replay
from screening.binding_workloads import fresh_miller as miller, hybrid_engine as engine, hybrid_farcaster4k as common
from screening.binding_workloads import miller_six, page4k_index as ix, pickle_port

OUT = Path(__file__).resolve().parent / 'outputs'
INPUT = r.ROOT / 'work/cache-lifetime/inputs.tsv'
ARMS = ('proofcache','compact-deep','compact-leaf','compact-frontier','pickle-demand','miller-both-side','cmp-router')
ROUTER = ('cmp-router','proofcache')


def run(mapping, events, manifest, arm, ttl, rep, out_dir):
    with ExitStack() as stack:
        stack.enter_context(ix.codec())
        if arm == 'cmp-router':
            stack.enter_context(patch.object(engine,'paper_pickle_bench',SimpleNamespace(clients=lambda *_:compact_audit.setup('batch-cache'))))
            stack.enter_context(patch.object(engine,'adaptive_fused',SimpleNamespace(execute=compact_router.compact_local)))
        if arm == miller.MILLER:
            stack.enter_context(patch.object(adaptive_fused,'consume',miller_six.consume_checkpoint))
        raw = None
        if rep == 0:
            wirepath = out_dir / f'{arm}-{ttl}d-queries.csv.gz'
            f = stack.enter_context(gzip.open(wirepath.with_suffix('.tmp'),'wt',compresslevel=1,newline=''))
            raw=csv.writer(f)
            raw.writerow(('seq','block','caller','type','day','cold','request_B','reply_B','query_cpu_ns'))
        t=now(); state=ix.Index(mapping); build=now()-t
        t=now()
        sessions={}
        book=engine.PriceBook(mapping,False) if arm in ROUTER else None
        view=common.EditView(state) if book else None
        pub=pickle_port.Publisher() if arm=='pickle-demand' else None
        setup=now()-t
        reset=update=seq=writes=purges=closed=peak=full=publisher_patch=publisher_issued=0
        day=epoch=0
        history,stats={},defaultdict(Counter)
        digest,wire=sha256(),sha256()
        for row,who,edits in events:
            if edits:
                t=now()
                if book: book.observe(edits,view)
                state.update(edits)
                if pub: pub.update(state,edits)
                update+=now()-t
                writes+=1
                continue
            day=(row.b-manifest['block_start'])//43200
            new_epoch=day//ttl if ttl else 0
            if new_epoch!=epoch:
                t=now()
                closed+=len(sessions)
                sessions.clear()
                state.sender=None
                if pub:
                    publisher_patch+=pub.patch_B
                    publisher_issued+=pub.issued_B
                    pub=pickle_port.Publisher()
                reset+=now()-t
                epoch=new_epoch
                purges+=1
            old=history.get(who)
            category=('first' if old is None else 'multi' if len(old)!=1 or len(row.q)!=1
                      else 'repeat' if old==row.q else 'switch')
            history[who]=row.q
            cold=who not in sessions
            if cold:
                t=now()
                sessions[who]=(engine.Session('rent',r.LIMIT) if book else miller.setup(arm)
                               if arm==miller.MILLER else common.setup(arm,pub))
                setup+=now()-t
            t=now()
            if book:
                rec=sessions[who].query(row,state,book,r.DOMAIN)
                size=rec['peak_B']
            else:
                rec,size=common.exchange(arm,sessions[who],who,row,state,None,pub)
            elapsed=now()-t
            if arm==miller.MILLER: size=miller.persistent(sessions[who][0])
            assert size<=r.LIMIT
            full+=rec.get('full_n',0)
            peak=max(peak,size)
            req,reply=rec['request_B'],rec['reply_B']
            for k in ('all',category,f'day{day:02}',f'day{day:02}-{category}'):
                a=stats[k]
                a['queries']+=1; a['cold']+=cold; a['request_B']+=req; a['reply_B']+=reply; a['query_ns']+=elapsed
            seq+=1
            if raw: raw.writerow((seq,row.b,who.hex(),category,day,int(cold),req,reply,elapsed))
            digest.update(row.version()+state.root+b''.join(v.to_bytes(32,'big') for v in row.truth))
            wire.update(req.to_bytes(4,'big')+reply.to_bytes(4,'big'))
        assert seq==manifest['queries'] and writes==manifest['write_groups'] and full==0
        assert purges==((day//ttl) if ttl else 0)
    if raw: wirepath.with_suffix('.tmp').replace(wirepath)
    total=build+setup+update+reset+stats['all']['query_ns']
    result=dict(arm=arm,ttl=ttl,rep=rep,build_ns=build,setup_ns=setup,reset_ns=reset,update_ns=update,
                total_ns=total,purges=purges,closed_sessions=closed,peak_B=peak,full=full,
                writes=writes,root=state.root.hex(),roots_answers_sha256=digest.hexdigest(),wire_sha256=wire.hexdigest(),
                publisher_patch_B=publisher_patch+(pub.patch_B if pub else 0),
                publisher_issued_B=publisher_issued+(pub.issued_B if pub else 0),stats=stats)
    path=out_dir / f'{arm}-{ttl}d-r{rep}.json'
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(result,indent=1)+'\n')
    temp.replace(path)
    print(arm,ttl,rep,round(total/1e9,3),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--rep',required=True,type=int)
    p.add_argument('--ttl',nargs='+',type=int,default=[0,1,3,7])
    p.add_argument('--arms',nargs='+',choices=ARMS,default=list(ARMS))
    p.add_argument('--input', type=Path, default=INPUT, help='I/Q/W TSV with adjacent JSON manifest')
    p.add_argument('--output-dir', type=Path, default=OUT)
    args=p.parse_args()
    args.output_dir.mkdir(parents=True,exist_ok=True)
    manifest=json.loads(args.input.with_suffix('.json').read_text())
    with args.input.open('rb') as f: assert file_digest(f,'sha256').hexdigest()==manifest['input_sha256']
    mapping,events=fresh72_replay.load_trace(args.input)
    arms=args.arms
    for i,ttl in enumerate(args.ttl):
        shift=(args.rep*3+i)%len(arms)
        ordered=arms[shift:]+arms[:shift]
        for arm in ordered[::1 if args.rep%2==0 else -1]:
            if not (args.output_dir/f'{arm}-{ttl}d-r{args.rep}.json').exists():
                run(mapping,events,manifest,arm,ttl,args.rep,args.output_dir)
