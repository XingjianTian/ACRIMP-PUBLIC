"""Read-rich extension; designed address lists on real call positions or 8 queries per write."""
import argparse
import json
from multiprocessing import get_context
from concurrent.futures import ProcessPoolExecutor
from statistics import median
from unittest.mock import patch

from screening.daily_binding import replay
from . import bench, policies, schedules

OUT = bench.OUT
FACTORY = policies.make_client
FAMILIES = {**policies.TUNINGS, "second_q": (2, 8, 32, policies.NEVER)}
GRID = {f"{k}:{p}": (k,p) for k, params in FAMILIES.items() for p in params}
SEEDS = (41,73,101)
REPS = 7


class SecondVisit(policies.WorkloadClient):
    """Load after the second visit large enough on this prefix."""
    def mode(self, prefix, keys):
        self.touch[prefix] = self.t
        if self.pages[prefix] is not None:
            return b"C"
        if self.param == policies.NEVER or len(keys) < self.param:
            return b"P"
        self.seen[prefix] += 1
        return b"F" if self.seen[prefix] >= 2 else b"P"


def factory(family,param):
    if family == "second_q":
        return SecondVisit(family,param)
    return FACTORY(family,param)


def initialize():
    global INITIAL, SOURCE, SNAP, DAY3
    INITIAL,SOURCE = replay.inputs()
    SNAP = bench.split_state(INITIAL,SOURCE)
    DAY3 = SNAP.copy()
    for r in SOURCE:
        if replay.SPLIT <= r.b < replay.SPLIT+43200:
            for k,v in r.writes:
                if v:
                    DAY3[k]=v
                else:
                    DAY3.pop(k,None)


def dataset(timing,name,seed):
    if timing == "matched":
        return schedules.make_matched_schedule(INITIAL,SOURCE,name,seed)
    return schedules.make_read_rich_schedule(INITIAL,SOURCE,name,seed,8)


def one(snapshot, rows, configs, rep):
    with patch.object(bench.policies, "make_client", factory):
        return bench.one(snapshot,rows,configs,rep)[0]


def choose(dev):
    return {k:min((r for r in dev if r["family"] == k),
                  key=lambda r:(r["bytes"],-r["param"]))["strategy"] for k in FAMILIES}


def get_dev(timing):
    rows = [r for r in dataset(timing,"mixed16",13) if r.b < replay.SPLIT]
    scores = one(INITIAL,rows,GRID,0)
    for s in scores:
        s.update(timing=timing,nrows=len(rows),seed=13)
    configs = choose(scores)
    print("dev",timing,configs,flush=True)
    return scores,configs


def run_seed(args):
    timing,name,seed,selected,full_timing = args
    rows = [r for r in dataset(timing,name,seed) if r.b >= replay.SPLIT]
    first = one(SNAP,rows,GRID,0)
    best_by_family = choose(first)
    freeze = set(selected.values())
    extra = set(best_by_family.values())
    pairs = {k:GRID[k] for k in sorted(freeze | extra)}
    output = first[:]
    reps = REPS if full_timing else 1
    for i in range(1,reps):
        output += one(SNAP,rows,pairs,i)
    for r in output:
        r.update(timing=timing,workload=name,seed=seed,split="holdout",frozen=r["strategy"] in freeze,
                 hindsight_family=r["strategy"] in extra)
    if timing == "matched" and name == "mixed16":
        for index, snapshot in [(0,SNAP),(1,DAY3)]:
            daily=[r for r in rows if (r.b-replay.SPLIT)//43200==index]
            scores=one(snapshot,daily,pairs,0)
            for r in scores:
                r.update(timing=timing,workload=name,seed=seed,split=f"cold_day{index+2}",
                         frozen=r["strategy"] in freeze, hindsight_family=r["strategy"] in extra)
            output.extend(scores)
    print(timing,name,seed,"calls",len(rows),"repetitions",reps,flush=True)
    return output


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--stage',choices=('primary','sensitivity','phases'),default='primary')
    parser.add_argument('--workers',type=int,default=3)
    args=parser.parse_args()
    if args.stage == 'phases':
        initialize()
        chosen=json.loads((OUT/'rich-primary-selection.json').read_text())['matched']
        configs={chosen[k]:GRID[chosen[k]] for k in ('rent','q_threshold','points','second_q')}
        details=[]
        for seed in SEEDS:
            generated=dataset('matched','mixed16',seed)
            holdout=[(i,r) for i,r in enumerate(generated) if r.b>=replay.SPLIT]
            steps=[r for _,r in holdout]
            labels=[schedules.phase_name('mixed16',seed,i) for i,_ in holdout]
            with patch.object(bench.policies,'make_client',factory):
                agg,phase,_=bench.one(SNAP,steps,configs,0,phase_labels=labels)
            for r in phase:
                r.update(seed=seed,timing='matched')
            details.extend(phase)
            print(seed, [(r['strategy'],r['bytes']) for r in agg],flush=True)
        bench.write_csv(OUT/'rich-phases.csv',details)
        return
    primary=args.stage=='primary'
    timings=['matched'] if primary else ['eight']
    initialize()
    tuning=[];frozen={}
    for timing in timings:
        scores,config = get_dev(timing)
        tuning.extend(scores);frozen[timing]=config
    stem='rich-'+args.stage
    bench.write_csv(OUT/(stem+'-development.csv'),tuning)
    (OUT/(stem+'-selection.json')).write_text(json.dumps(frozen,indent=2)+'\n')
    jobs=[(t,'mixed16',s,c,primary) for t,c in frozen.items() for s in SEEDS]
    if not primary:
        c=json.loads((OUT/'rich-primary-selection.json').read_text())['matched']
        jobs.extend(('matched',n,41,c,False) for n in ('sparse','dense'))
    data=[]
    with ProcessPoolExecutor(max_workers=args.workers,mp_context=get_context('spawn'),initializer=initialize) as pool:
        for output in pool.map(run_seed,jobs):
            data.extend(output)
            bench.write_csv(OUT/(stem+'-repeats.csv'),data)
    grouped={}
    for r in data:
        key=tuple(r[k] for k in ('timing','workload','seed','split','strategy'))
        grouped.setdefault(key,[]).append(r)
    summary=[]
    for groups in grouped.values():
        one_row=groups[0].copy()
        assert len(set(x['bytes'] for x in groups))==1
        one_row.pop('rep')
        one_row.update(repetitions=len(groups))
        for k in list(one_row):
            if k.endswith('_ns'):
                one_row[k[:-3]+'_ms']=median(x[k] for x in groups)/1e6
                del one_row[k]
        summary.append(one_row)
    bench.write_csv(OUT/(stem+'-summary.csv'),summary)

if __name__=='__main__':
    main()
