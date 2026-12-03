"""Fixed three-way local-proof benchmark on a frozen Farcaster event stream."""
import argparse
import csv
import gzip
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
from unittest.mock import patch

from screening.daily_binding import replay as r
from . import adaptive_fused, bench, fresh72_replay, hybrid_farcaster4k as original
from . import miller_six as six, page4k_index as ix
from .fresh_miller_projection import BatchProjection

MILLER = "miller-both-side"
ARMS = ("compact-deep", "compact-leaf", MILLER)
OUT = fresh72_replay.OUT
FIELDS = ("seq", "position", "caller", "keys", "scopes", "arm", "request_B", "reply_B",
          "query_cpu_ns", "client_ns", "server_ns")


def setup(arm):
    client, sender = original.setup("compact-leaf" if arm == MILLER else arm, None)
    if arm == MILLER:
        before = client.memo.cost()
        client.memo, sender = BatchProjection(), BatchProjection()
        client.size += client.memo.cost() - before
    return client, sender


def persistent(client):
    memo = client.memo
    if not isinstance(memo, BatchProjection):
        return client.peak
    # All keys/children are byte strings of length 32 and all projections are 2-tuples.
    # This is algebraically identical to cache_bytes(), avoiding an O(n) diagnostic per query.
    cost = 3 * sys.getsizeof(bytes(32)) + sys.getsizeof((None,None))
    return client.size + sys.getsizeof(memo.cache) + len(memo.cache) * cost


def self_check():
    # All X1 cases still use the exact frozen implementation for a single scope.
    with (r.ROOT/"results/miller-six/reads.csv").open() as f:
        ref = {(x["origin"],x["sequence"],int(x["read"])): x for x in csv.DictReader(f)
               if x["arm"] == MILLER}
    class SingleCompatible(BatchProjection):
        def __init__(self, mode):
            assert mode == MILLER
            super().__init__()
    with patch.object(six,"ProjectionMemo",SingleCompatible), patch.object(adaptive_fused,"consume",six.consume_checkpoint):
        for origin, outcome in six.CASES:
            for x in six.sequence(MILLER, origin, outcome, True):
                known = ref[origin, outcome, x["read"]]
                assert x["directory_hex"] == known["directory_hex"]
                assert (x["request_B"],x["reply_B"]) == (int(known["request_B"]),int(known["reply_B"]))
    keys = six.KEYS
    initial = {keys[n]:n+1 for n in (0,1,4,6,7)}
    state = ix.Index(initial)
    with ix.codec(), patch.object(adaptive_fused,"consume",six.consume_checkpoint):
        client, sender = setup(MILLER)
        for i, ids in enumerate(((0,2,6), (0,3,6), (0,2,6), (0,), (1,7), (0,2,6))):
            if i == 2:
                initial[keys[4]] = 28
                state.update([(keys[4],28)])
            query = tuple(keys[n] for n in ids)
            row = r.Row(i,0,0,"","",query,(),tuple(initial.get(k,0) for k in query))
            original.exchange(MILLER,(client,sender),b"",row,state,None,None)
            assert client.memo.cache == sender.cache and client.memo.tree == sender.tree
            assert persistent(client) == client.size + client.memo.cache_bytes() < r.LIMIT
        client, sender = setup(MILLER)
        encode = sender.encode
        def broken(data, point=False, dry=False):
            wire = encode(data,point,dry)
            return wire if point else wire[:-1] + bytes([wire[-1]^1])
        sender.encode = broken
        try:
            original.exchange(MILLER,(client,sender),b"",row,state,None,None)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted corrupt multiple-key proof")


def run(path, dest, rep):
    mapping, events = fresh72_replay.load_trace(path)
    t = r.NOW()
    state = ix.Index(mapping)
    build_ns = r.NOW() - t
    first_root = state.root.hex()
    rows_file = dest / f"controls-{rep}-queries.csv.gz"
    tmp = rows_file.with_suffix(".tmp")
    sessions, stats = {}, {arm: Counter() for arm in ARMS}
    wire_hash = {arm: sha256() for arm in ARMS}
    reads = key_reads = writes = multiple = multiple_scopes = update_ns = 0
    answer_hash = sha256()
    with ix.codec(), patch.object(adaptive_fused, "consume", six.consume_checkpoint), gzip.open(tmp, "wt", compresslevel=1, newline="") as f:
        writer = csv.writer(f)
        writer.writerow(FIELDS)
        for row, who, edits in events:
            if edits:
                t = r.NOW()
                state.update(edits)
                update_ns += r.NOW() - t
                for k, v in edits:
                    if v:
                        mapping[k] = v
                    else:
                        mapping.pop(k, None)
                writes += 1
                continue
            assert tuple(mapping.get(k, 0) for k in row.q) == row.truth
            token = row.version()
            answer_hash.update(token + bytes([len(row.q)]))
            for k, v in zip(row.q,row.truth,strict=True):
                answer_hash.update(k+v.to_bytes(8,"big"))
            scopes = len({k[0] for k in row.q})
            multiple += len(row.q) > 1
            multiple_scopes += scopes > 1
            if who not in sessions:
                pool = sessions[who] = {}
                for arm in ARMS:
                    t = r.NOW()
                    pool[arm] = setup(arm)
                    stats[arm]["setup_ns"] += r.NOW() - t
            for arm in r.round_robin(ARMS, reads + rep):
                pair = sessions[who][arm]
                t = r.NOW()
                record, _ = original.exchange(arm, pair, who, row, state, None, None)
                elapsed = r.NOW() - t
                peak = persistent(pair[0])
                assert peak <= r.LIMIT
                req, reply = record["request_B"], record["reply_B"]
                client_ns, server_ns = record["client_ns"], record["server_ns"]
                sums = stats[arm]
                sums.update(request_B=req,reply_B=reply,query_ns=elapsed,client_ns=client_ns,server_ns=server_ns)
                sums["peak_B"] = max(sums["peak_B"], peak)
                wire_hash[arm].update(req.to_bytes(4,"big") + reply.to_bytes(4,"big"))
                writer.writerow((reads,token.hex(),who.hex(),len(row.q),scopes,arm,req,reply,
                                 elapsed,client_ns,server_ns))
            reads += 1
            key_reads += len(row.q)
    assert state.root == ix.Index(mapping).root
    if path == fresh72_replay.INPUT:
        manifest = json.loads(path.with_name("inputs.json").read_text())
        assert (answer_hash.hexdigest(), reads, key_reads, writes, len(sessions),len(mapping)) == (
            manifest["read_answers_sha256"],manifest["queries"],manifest["key_reads"],
            manifest["write_groups"],manifest["callers"],manifest["final_members"])
    for pool in sessions.values():
        client, sender = pool[MILLER]
        assert client.memo.cache == sender.cache and client.memo.tree == sender.tree
        assert persistent(client) == client.size + client.memo.cache_bytes()
    results = []
    for arm, acc in stats.items():
        results.append(dict(arm=arm,rep=rep,queries=reads,keys=key_reads,sessions=len(sessions),edits=writes,
                            multi_key_reads=multiple,multi_scope_reads=multiple_scopes,**acc,
                            bytes=acc["request_B"]+acc["reply_B"],build_ns=build_ns,update_ns=update_ns,
                            total_ns=build_ns+update_ns+acc["setup_ns"]+acc["query_ns"],
                            initial_root=first_root,final_root=state.root.hex(),
                            read_answers_sha256=answer_hash.hexdigest(),
                            wire_lengths_sha256=wire_hash[arm].hexdigest()))
    tmp.replace(rows_file)
    bench.write_csv(dest/f"controls-{rep}.csv",results)
    return results


def summarize(dest):
    runs = []
    for rep in range(3):
        with (dest / f"controls-{rep}.csv").open() as f:
            runs.append({x["arm"]:x for x in csv.DictReader(f)})
    results = []
    for arm in ARMS:
        repeats = [batch[arm] for batch in runs]
        fields = ("arm","queries","keys","sessions","edits","multi_key_reads","multi_scope_reads","request_B","reply_B",
                  "bytes","peak_B","initial_root","final_root","read_answers_sha256","wire_lengths_sha256")
        assert all(len({x[field] for x in repeats}) == 1 for field in fields)
        first = repeats[0]
        row = {field:first[field] for field in fields}
        for label, key in (("query_cpu_s","query_ns"),("client_cpu_s","client_ns"),
                           ("server_cpu_s","server_ns"),("cpu_s","total_ns")):
            row[label] = median(int(x[key]) for x in repeats) / 1e9
        row["deep_saved_pct"] = 100 * (1-int(runs[0]["compact-deep"]["bytes"])/int(first["bytes"]))
        for label, key in (("deep_minus_ms","total_ns"),("deep_query_minus_ms","query_ns")):
            row[label] = median(int(rr["compact-deep"][key])-int(rr[arm][key]) for rr in runs)/1e6
        results.append(row)
    bench.write_csv(dest/"controls-summary.csv",results)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input",type=Path,default=fresh72_replay.INPUT)
    parser.add_argument("--out",type=Path,default=OUT)
    parser.add_argument("--mode",choices=("run","selftest","summary"),default="run")
    parser.add_argument("--rep",type=int,default=0)
    args = parser.parse_args()
    if args.mode == "selftest":
        self_check()
        print("six exact short sequences and multi-scope verification passed")
    elif args.mode == "summary":
        print(summarize(args.out))
    else:
        args.out.mkdir(exist_ok=True,parents=True)
        print(run(args.input,args.out,args.rep))
