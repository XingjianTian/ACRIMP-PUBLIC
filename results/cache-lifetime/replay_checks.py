"""Check all Python replay outputs against the frozen trace, not just across methods."""
import csv, gzip, json
from hashlib import sha256
from pathlib import Path

from replay import ARMS, OUT, INPUT
from screening.binding_workloads import fresh72_replay as fresh

meta=json.loads(INPUT.with_suffix('.json').read_text())
mapping,events=fresh.load_trace(INPUT)
assert meta['initial_members']==len(mapping)
prev={}; expected=[]; verified=sha256()
for row,caller,edits in events:
    if edits:
        for k,v in edits:
            if v: mapping[k]=v
            else: del mapping[k]
        continue
    assert tuple(mapping.get(k,0) for k in row.q)==row.truth
    verified.update(row.version()+bytes([len(row.q)]))
    for k,v in zip(row.q,row.truth,strict=True): verified.update(k+v.to_bytes(8,'big'))
    old=prev.get(caller)
    typ='first' if old is None else 'multi' if len(old)!=1 or len(row.q)!=1 else 'repeat' if old==row.q else 'switch'
    expected.append((row.b,caller.hex(),typ))
    prev[caller]=row.q
assert verified.hexdigest()==meta['read_answers_sha256'] and len(mapping)==meta['final_members']
root_series=set()
for d in (0,1,3,7):
    fixed=None
    deep=None
    for arm in ('compact-frontier','compact-deep','pickle-demand','proofcache',*[k for k in ARMS if k not in ('compact-frontier','compact-deep','pickle-demand','proofcache')]):
        files=[json.loads((OUT/f'{arm}-{d}d-r{n}.json').read_text()) for n in range(3)]
        assert len({r['wire_sha256'] for r in files})==len({r['peak_B'] for r in files})==1
        assert all(r['writes']==meta['write_groups'] and r['full']==0 and r['peak_B']<=2**20 for r in files)
        for r in files: root_series.add((r['root'],r['roots_answers_sha256']))
        with gzip.open(OUT/f'{arm}-{d}d-queries.csv.gz','rt') as f:
            ledger=list(csv.DictReader(f))
        assert len(ledger)==meta['queries']
        old_epoch=-1; seen=set(); wire=[]; digest=sha256()
        for i,(row,(block,caller,cat)) in enumerate(zip(ledger,expected,strict=True),1):
            day=(block-meta['block_start'])//meta['blocks_per_day']
            epoch=day//d if d else 0
            if old_epoch!=epoch: seen.clear(); old_epoch=epoch
            assert (int(row['seq']), int(row['block']), row['caller'], row['type'], int(row['day']), int(row['cold']))==(i,block,caller,cat,day,int(caller not in seen))
            seen.add(caller)
            req,reply=int(row['request_B']),int(row['reply_B'])
            digest.update(req.to_bytes(4,'big')+reply.to_bytes(4,'big'))
            wire.append(req+reply)
        assert digest.hexdigest()==files[0]['wire_sha256']
        if arm=='compact-frontier': fixed=wire
        if arm=='compact-deep': deep=wire
        if arm=='pickle-demand': assert wire==fixed
        if arm=='proofcache': assert all(a-b==1 for a,b in zip(wire,deep,strict=True))
assert len(root_series)==1
(OUT/'checks.json').write_text(json.dumps(dict(queries=meta['queries'],key_reads=meta['key_reads'],writes=meta['write_groups'],point_truth_and_digest_checked=True,
        root_series_and_final_root=sorted(root_series)[0],arms=len(ARMS),purge_intervals=[0,1,3,7],reps=3,all_cold_labels_verified=True,canonical_wire_hash_matches_all_reps=True,
        fixed_pickle_equal_per_query=True,router_minus_deep_exactly_one_byte_per_query=True),indent=2)+'\n')
