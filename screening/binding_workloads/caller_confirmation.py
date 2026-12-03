"""Verify three fixed 4 KiB strategies on one chronological I/Q/W trace."""
import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from screening.daily_binding import replay as r
from . import adaptive_directory, fresh72_replay, fresh72_reuse, hybrid_farcaster4k
from . import page4k_index, pickle_port

ARMS = ("compact-deep", "compact-leaf", "pickle-demand")
TARGET = bytes.fromhex("00000000fc700472606ed4fa22623acf62c60553")
OUT = r.ROOT / "results/caller-confirm72"
DAY_BLOCKS = 43200


def read_input(path):
    manifest = json.loads(path.with_suffix(".json").read_text())
    with path.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == manifest["input_sha256"]
    return manifest, *fresh72_replay.load_trace(path)


def write_csv(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run_arm(path, arm):
    manifest, initial, events = read_input(path)
    assert len(initial) == manifest["initial_members"]
    t = r.NOW()
    state = page4k_index.Index(initial)
    build = r.NOW() - t
    t = r.NOW()
    publisher = pickle_port.Publisher() if arm == "pickle-demand" else None
    publisher_setup = r.NOW() - t if publisher else 0
    initial_root = state.root.hex()
    sessions, days = {}, defaultdict(Counter)
    first_block = manifest["block_start"]
    writes = update = publisher_update = 0
    answers, roots = hashlib.sha256(), hashlib.sha256()
    with page4k_index.codec():
        for row, who, edits in events:
            if edits:
                t = r.NOW()
                state.update(edits)
                update += r.NOW() - t
                if publisher:
                    t = r.NOW()
                    publisher.update(state, edits)
                    publisher_update += r.NOW() - t
                writes += 1
                continue
            assert first_block <= row.b < manifest["block_end_exclusive"]
            group = "target" if who == TARGET else "others"
            record = days[group, (row.b - first_block) // DAY_BLOCKS + 1]
            if who not in sessions:
                t = r.NOW()
                sessions[who] = hybrid_farcaster4k.setup(arm, publisher)
                record["setup_ns"] += r.NOW() - t
            t = r.NOW()
            exchange, peak = hybrid_farcaster4k.exchange(
                arm, sessions[who], who, row, state, None, publisher)
            record["query_ns"] += r.NOW() - t  # Includes the PICKLE subscription.
            assert peak <= r.LIMIT
            record["peak_B"] = max(record["peak_B"], peak)
            for field in ("request_B", "reply_B"):
                record[field] += exchange[field]
            record["queries"] += 1
            record["keys"] += len(row.q)
            answers.update(row.version() + bytes([len(row.q)]))
            for k, v in zip(row.q, row.truth, strict=True):
                answers.update(k + v.to_bytes(8, "big"))
            roots.update(row.version() + state.root)
    assert answers.hexdigest() == manifest["read_answers_sha256"]
    assert sum(a["queries"] for a in days.values()) == manifest["queries"]
    assert sum(a["keys"] for a in days.values()) == manifest["key_reads"]
    assert writes == manifest["write_groups"] and len(sessions) == manifest["callers"]
    return dict(arm=arm, input_sha256=manifest["input_sha256"], answer_sha256=answers.hexdigest(),
                position_roots=roots.hexdigest(), initial_root=initial_root, final_root=state.root.hex(),
                writes=writes, build_ns=build, update_ns=update, publisher_setup_ns=publisher_setup,
                publisher_update_ns=publisher_update, shared_issued_B=publisher.issued_B if publisher else 0,
                shared_patch_B=publisher.patch_B if publisher else 0,
                days=[dict(group=g, day=d, **c) for (g,d),c in sorted(days.items())])


def mechanism(path, prefix, expected):
    """Track deep/leaf for the target and replay all publisher activity on the PICKLE arm."""
    manifest, initial, events = read_input(path)
    state = page4k_index.Index(initial)
    h = fresh72_reuse.History()
    sessions = [hybrid_farcaster4k.setup(arm, None) for arm in ARMS[:2]]
    publisher = pickle_port.Publisher()
    pickle_sessions = {}
    epochs = [0] * 512
    seq = 0
    rows = []
    with page4k_index.codec():
        for row, who, edits in events:
            if edits:
                touched = set()
                for key, _ in edits:
                    n = 256 + key[0]
                    while n and n not in touched:
                        touched.add(n)
                        n //= 2
                before = {n:adaptive_directory.current(state, n) for n in touched}
                state.update(edits)
                publisher.update(state, edits)
                for n in touched:
                    epochs[n] += before[n] != adaptive_directory.current(state, n)
                continue
            seq += 1
            if who not in pickle_sessions:
                pickle_sessions[who] = hybrid_farcaster4k.setup("pickle-demand", publisher)
            packet, peak = hybrid_farcaster4k.exchange(
                "pickle-demand", pickle_sessions[who], who, row, state, None, publisher)
            assert peak <= r.LIMIT
            if who == TARGET:
                deep, leaf = h.exchange(row, who, state, *sessions, seq, epochs)
                rows.append(dict(seq=seq, target_seq=len(rows)+1, day=(row.b-manifest["block_start"])//DAY_BLOCKS+1,
                                 block=row.b, position=row.version().hex(), deep_B=deep, leaf_B=leaf,
                                 pickle_B=packet["request_B"]+packet["reply_B"]))
    for i, field in enumerate(("deep_B", "leaf_B", "pickle_B")):
        assert sum(x[field] for x in rows) == expected[ARMS[i]]
    if not rows:
        return
    write_csv(OUT / (prefix+"-target-queries.csv"), rows)
    ordinal = {x["seq"]:x["target_seq"] for x in rows}
    assets = [dict(**a, same_epoch_at_end=int(epochs[a["node"]] == a["epoch"]),
                   target_gap=ordinal[a["first_direct"]]-ordinal[a["seq"]] if a["first_direct"] else "")
              for a in h.assets]
    if assets:
        write_csv(OUT / (prefix+"-target-assets.csv"), assets)


def summarize(runs, prefix):
    days = []
    totals = []
    for run in runs:
        dayrows = run["days"]
        for d in dayrows:
            days.append(dict(rep=run["rep"], arm=run["arm"], group=d["group"], day=d["day"],
                             queries=d["queries"], keys=d["keys"], request_B=d["request_B"],
                             reply_B=d["reply_B"], bytes=d["request_B"]+d["reply_B"], peak_B=d["peak_B"],
                             setup_ns=d.get("setup_ns",0), query_ns=d["query_ns"]))
        for group in ("target","others","all"):
            selection = [d for d in dayrows if d["group"]==group or group=="all"]
            acc = Counter()
            for d in selection:
                acc.update({k:d.get(k,0) for k in ("queries","request_B","reply_B","setup_ns","query_ns")})
            shared = run["build_ns"]+run["update_ns"]+run["publisher_setup_ns"]+run["publisher_update_ns"]
            totals.append(dict(rep=run["rep"], arm=run["arm"], group=group, queries=acc["queries"],
                               bytes=acc["request_B"]+acc["reply_B"], peak_B=max((x["peak_B"] for x in selection), default=0),
                               cpu_ns=acc["setup_ns"]+acc["query_ns"]+(shared if group=="all" else 0)))
    write_csv(OUT / (prefix+"-days.csv"),days)
    write_csv(OUT / (prefix+"-totals.csv"),totals)
    condensed=[]
    for group in ("target","others","all"):
        for arm in ARMS:
            block=[q for q in totals if q["arm"]==arm and q["group"]==group]
            deep=[q for q in totals if q["arm"]==ARMS[0] and q["group"]==group]
            assert len({(q["queries"],q["bytes"],q["peak_B"]) for q in block})==1
            q=block[0]; saved=q["bytes"]-deep[0]["bytes"]
            condensed.append(dict(group=group,arm=arm,queries=q["queries"],bytes=q["bytes"],peak_B=q["peak_B"],
                                  cpu_s=median(v["cpu_ns"] for v in block)/1e9,deep_saved_B=saved,
                                  deep_saved_pct=100*saved/q["bytes"] if q["bytes"] else "",
                                  paired_deep_extra_cpu_s=median(d["cpu_ns"]-v["cpu_ns"] for d,v in zip(deep,block,strict=True))/1e9))
    write_csv(OUT / (prefix+"-summary.csv"),condensed)
    return {row["arm"]:row["bytes"] for row in condensed if row["group"]=="target"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("prefix",choices=("discovery-bench","holdout-bench"))
    p.add_argument("--arm",choices=ARMS)
    args=p.parse_args()
    if args.arm:
        print(json.dumps(run_arm(args.input,args.arm)))
        return
    OUT.mkdir(parents=True,exist_ok=True)
    runs=[]
    for rep in range(3):
        for arm in ARMS[rep:]+ARMS[:rep]:
            output=subprocess.check_output(
                [sys.executable,"-m",__spec__.name,str(args.input),args.prefix,"--arm",arm],text=True,
                env=dict(os.environ,PYTHONHASHSEED="0"))
            runs.append(dict(rep=rep,**json.loads(output)))
            print(rep,arm,flush=True)
    for key in ("input_sha256","answer_sha256","position_roots","initial_root","final_root","writes"):
        assert len({run[key] for run in runs})==1,key
    (OUT / (args.prefix+"-runs.json")).write_text(json.dumps(runs,indent=2)+"\n")
    target=summarize(runs,args.prefix)
    mechanism(args.input,args.prefix,target)


if __name__=="__main__":
    main()
