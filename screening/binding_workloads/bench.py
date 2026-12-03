"""Verified phase-change and factor sweeps on the fixed Farcaster update stream."""
import argparse
import csv
import gzip
import json
import multiprocessing
import statistics
import os
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter

from screening.daily_binding import auth, replay
from . import policies, schedules

OUT = replay.ROOT / "results/binding-workloads"
DEV_SEED = 13
TEST_SEEDS = (41, 73, 101)
PRIMARY = "mixed16"
REPS = 7
ALL_CONFIGS = {f"{k}:{p}":(k,p) for k,ps in policies.TUNINGS.items() for p in ps}
NANO = 1_000_000

def split_state(initial, rows):
    snapshot = initial.copy()
    for row in rows:
        if row.b >= replay.SPLIT:
            break
        for k,v in row.writes:
            if v:
                snapshot[k] = v
            else:
                snapshot.pop(k,None)
    return snapshot

def one(initial_mapping_at_snapshot, rows, configs, rep=0, phase_labels=None, raw=False):
    """Interleave strategies per request; share measured common index setup and writes."""
    now=replay.NOW
    start=now()
    state=auth.State(initial_mapping_at_snapshot)
    history={(s,state.shard_root(s)):state.page(s) for s in range(256)}
    init=now()-start
    ordered=list(configs)
    if not ordered:
        raise ValueError("empty policy set")
    acc={name:Counter() for name in ordered}
    phases=defaultdict(Counter)
    logs=[]
    sessions={}
    for name in replay.round_robin(ordered,rep):
        fam,param=configs[name]
        t=now()
        cli=policies.make_client(fam,param)
        c=now()
        server=replay.NodeMemo(True)
        end=now()
        sessions[name]=(cli,server)
        acc[name].update(client_ns=c-t,server_ns=end-c,setup_ns=end-t,index_init_ns=init)
    for i,row in enumerate(rows):
        phase=phase_labels[i] if phase_labels else 'all'
        if row.q:
            for name in replay.round_robin(ordered,i+rep):
                cli,shadow=sessions[name]
                d=replay.execute(row,cli,shadow,state,history)
                pk=d.pop("peak_cache_B")
                d.pop("cache_B")
                assert pk<=replay.LIMIT
                d.update(calls=1,keys=len(row.q),bytes=d['request_B']+d['reply_B'])
                acc[name].update(d)
                acc[name]['peak_cache_B']=max(acc[name]['peak_cache_B'],pk)
                if phase_labels:
                    phases[name,phase].update(d)
                if raw:
                    logs.append(dict(strategy=name,index=i,block=row.b,txi=row.txi,seq=row.i,phase=phase,peak_cache_B=pk,**d))
        if row.writes:
            t=now()
            state.update(row.writes)
            for s in {k[0] for k,_ in row.writes}:
                history[s,state.shard_root(s)]=state.page(s)
            elapsed=now()-t
            for name in ordered:
                acc[name].update(update_ns=elapsed,writes=len(row.writes),versions=1)
                if phase_labels:
                    phases[name,phase]['update_ns']+=elapsed
    results=[]
    for name,(fam,p) in configs.items():
        a=acc[name]
        assert a['bytes']==a['request_B']+a['reply_B']
        total=a['client_ns']+a['server_ns']+a['update_ns']+a['index_init_ns']
        results.append(dict(strategy=name,family=fam,param=p,rep=rep,total_ns=total,**a))
    ph=[dict(strategy=k[0],phase=k[1],**v) for k,v in phases.items()]
    return results,ph,logs

def write_csv(path, records, compressed=False):
    if not records:
        raise ValueError("empty output "+str(path))
    tmp=path.with_suffix(path.suffix+".tmp")
    opener=gzip.open if compressed else open
    with opener(tmp,"wt",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in records for k in r)))
        writer.writeheader()
        writer.writerows(records)
    os.replace(tmp,path)

def schedule_inputs(init,original,name,seed,cadence,dev):
    full=schedules.make_schedule(init,original,name=name,seed=seed,cadence=cadence)
    assert [(r.version(),r.writes) for r in full if r.writes]==[(r.version(),r.writes) for r in original if r.writes]
    n=0;out=[];phase=[]
    for r in full:
        include=(r.b<replay.SPLIT)==dev
        if include:
            out.append(r)
            if name in schedules.PHASE_NAMES:
                phase.append(schedules.phase_name(name,seed,n))
        if r.q:
            n+=1
    return out,phase

def run_dev():
    initial,original=replay.inputs()
    train,labels=schedule_inputs(initial,original,PRIMARY,DEV_SEED,1,True)
    results,_,_=one(initial,train,ALL_CONFIGS)
    write_csv(OUT/'development.csv',results)
    selected={}
    for fam in policies.TUNINGS:
        candidates=[r for r in results if r['family']==fam]
        # Equal bytes: choose larger admission parameter; the off switch is maximal.
        selected[fam]=min(candidates,key=lambda r:(r['bytes'],-r['param']))['param']
    (OUT/'selection.json').write_text(json.dumps(selected,indent=2)+'\n')
    print("Development selection",selected,flush=True)
    return selected

def common_inputs():
    global BASE,SOURCE,SNAPSHOT
    BASE,SOURCE=replay.inputs()
    SNAPSHOT=split_state(BASE,SOURCE)

def run_job(job):
    name,seed,cad,group,rep,configs,raw=job
    rows,labels=schedule_inputs(BASE,SOURCE,name,seed,cad,False)
    agg,ph,log=one(SNAPSHOT,rows,configs,rep,labels,raw=raw)
    tag=dict(workload=name,seed=seed,cadence=cad,group=group)
    for rec in agg:
        rec.update(tag)
    for rec in ph+log:
        rec.update(tag,rep=rep)
    return agg,ph,log

def run_primary():
    common_inputs()
    allrows=[];phase=[];raw=[]
    for rep in range(REPS):
        for seed in replay.round_robin(list(TEST_SEEDS),rep):
            t=perf_counter()
            # Strong in-hindsight grid scores can be computed once because exact bytes
            # are deterministic; repeat timings for these competing grid settings too.
            configs=ALL_CONFIGS
            a,p,r=run_job((PRIMARY,seed,1,"primary",rep,configs,rep==0))
            allrows+=a; phase+=p;raw+=r
            print("primary",seed,rep,round(perf_counter()-t,2),flush=True)
        write_csv(OUT/'primary.csv',allrows)
        if rep==0:
            write_csv(OUT/'primary-phases.csv',phase)
            write_csv(OUT/'primary-packets.csv.gz',raw,True)
    write_csv(OUT/'primary-phases.csv',phase)
    for seed in TEST_SEEDS:
        for label in ALL_CONFIGS:
            subset=[x for x in allrows if x["seed"]==seed and x["strategy"]==label]
            assert len(subset)==REPS and len({x["bytes"] for x in subset})==1

def run_surface(workers):
    jobs=[]
    for name in schedules.MATRIX_NAMES:
        for cadence in (1,8):
            jobs.append((name,41,cadence,'grid',0,ALL_CONFIGS,False))
    for n in ('mixed4','mixed64','alternating'):
        for s in TEST_SEEDS:
            jobs.append((n,s,1,'phase-length',0,ALL_CONFIGS,False))
    for s in TEST_SEEDS:
        jobs.append((PRIMARY,s,8,'update-cadence',0,ALL_CONFIGS,False))
    res=[];ph=[]
    # Independent processes only for exploratory surface timings. Primary paired
    # process timings run before this stage in a single process.
    with ProcessPoolExecutor(workers,initializer=common_inputs,mp_context=multiprocessing.get_context("spawn")) as pool:
        for i,(a,p,_) in enumerate(pool.map(run_job,jobs),1):
            res+=a;ph+=p
            write_csv(OUT/'surface.csv',res)
            if ph:write_csv(OUT/'surface-phases.csv',ph)
            if i%4==0: print("surface",i,"/",len(jobs),flush=True)

def summaries():
    """Verify accounting and separate best-in-hindsight controls from frozen policies."""
    selected=json.loads((OUT/'selection.json').read_text())
    locked={family:f"{family}:{p}" for family,p in selected.items()}
    with (OUT/'primary.csv').open() as f:
        raw=list(csv.DictReader(f))
    primary={}
    for row in raw:
        k=(row['seed'],row['strategy'],int(row['rep']))
        assert k not in primary
        primary[k]=row
        assert int(row['bytes'])==int(row['request_B'])+int(row['reply_B'])
        assert int(row['peak_cache_B'])<=replay.LIMIT
    assert len(primary)==len(TEST_SEEDS)*len(ALL_CONFIGS)*REPS
    fixed=[locked[f] for f in ('points','incremental','refetch')]
    simple=[s for s in ALL_CONFIGS if s.split(':')[0] in ('q_threshold','freq_threshold')]
    def choose(ids, seeds):
        return min(ids,key=lambda s:(sum(int(primary[str(seed),s,0]['bytes']) for seed in seeds),s))
    comparators={'rent_frozen':locked['rent'],'best_fixed_hindsight':choose(fixed,TEST_SEEDS),
        'q_threshold_frozen':locked['q_threshold'],'freq_threshold_frozen':locked['freq_threshold'],
        'best_simple_hindsight':choose(simple,TEST_SEEDS),
        'best_rent_hindsight':choose([s for s in ALL_CONFIGS if s.startswith('rent:')],TEST_SEEDS)}
    table=[]
    for which,s in comparators.items():
        for seedset in [(s,) for s in TEST_SEEDS]+[TEST_SEEDS]:
            reps=[]
            for rep in range(REPS):
                group=[primary[str(seed),s,rep] for seed in seedset]
                reps.append(sum(int(r['total_ns']) for r in group))
            def pooled_bytes(strategy):
                return sum(int(primary[str(seed),strategy,0]['bytes']) for seed in seedset)
            d=[]
            for rep,dt in enumerate(reps):
                other=sum(int(primary[str(seed),comparators["rent_frozen"],rep]['total_ns']) for seed in seedset)
                d.append((other-dt)/NANO)
            q=statistics.quantiles(d,n=4,method='inclusive')
            table.append(dict(label=which,strategy=s,seeds='+'.join(map(str,seedset)),
                bytes=pooled_bytes(s),total_cpu_ms=statistics.median(reps)/NANO,
                rent_minus_control_B=pooled_bytes(comparators['rent_frozen'])-pooled_bytes(s),
                rent_minus_control_ms=statistics.median(d),cpu_delta_q1=q[0],cpu_delta_q3=q[2]))
    write_csv(OUT/'primary-comparisons.csv',table)
    if not (OUT/'surface.csv').exists():return
    with (OUT/'surface.csv').open() as f: surface=list(csv.DictReader(f))
    groups=defaultdict(dict)
    for row in surface:
        assert int(row['bytes'])==int(row['request_B'])+int(row['reply_B'])
        assert int(row['peak_cache_B'])<=replay.LIMIT
        groups[row['workload'],row['seed'],row['cadence']][row['strategy']]=row
    assert len(groups)==60 and all(len(rs)==len(ALL_CONFIGS) for rs in groups.values())
    table=[]
    for (name,seed,cad),rs in sorted(groups.items()):
        def lowest(ids):
            return min(ids,key=lambda s:(int(rs[s]['bytes']),s))
        bfixed=lowest(fixed); bsimple=lowest(simple)
        brent=lowest([s for s in ALL_CONFIGS if s.startswith("rent:")])
        def b(s):return int(rs[s]['bytes'])
        table.append(dict(workload=name,seed=seed,cadence=cad,
            frozen_rent_B=b(locked['rent']),fixed_best=bfixed,fixed_B=b(bfixed),
            simple_best_hindsight=bsimple,simple_best_B=b(bsimple),
            rent_best_hindsight=brent,rent_best_B=b(brent),
            points_B=b(locked['points']),incremental_B=b(locked['incremental']),
            refetch_B=b(locked['refetch']),point_saving_vs_eager_patch=round(1-b(locked['points'])/b(locked['incremental']),6),
            rent_best_gain_vs_min_control=round(1-b(brent)/min(b(bfixed),b(bsimple)),6)))
    write_csv(OUT/'surface-comparisons.csv',table)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('stage',choices=['all','development','primary','surface','summarize'])
    parser.add_argument('--workers',type=int,default=4)
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    if args.stage in ('all','development'):run_dev()
    if args.stage in ('all','primary'):run_primary()
    if args.stage in ('all','surface'):run_surface(args.workers)
    if args.stage in ('all','summarize'):summaries()
if __name__=='__main__':main()
