"""Run the frozen directory proofs on an independent USDC blacklist read/write trace."""

import argparse
import csv
import gzip
import json
from collections import Counter, defaultdict
from hashlib import sha256
from math import ceil
from statistics import median
from time import perf_counter_ns
from unittest.mock import patch

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import adaptive_fused, bench, pickle_port
from .adaptive_directory_bench import ServingState
from .paper_pickle_bench import ARMS, clients

DATA = r.ROOT / "data/raw/independent-confirmation"
OUT = r.ROOT / "results/independent-confirmation"
DOMAIN = b"binding-v1:1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48:blacklisted"


def read_inputs(data=DATA):
    with gzip.open(data / "initial.json.gz", "rt") as src:
        initial = {r.address(key): value for key, value in json.load(src).items()}
    assert initial and set(initial.values()) == {1}
    oracle = initial.copy()
    digest = sha256()
    for key, value in sorted(initial.items()):
        digest.update(key + bytes([value]))
    events = []
    stamp = b""
    with gzip.open(data / "events.jsonl.gz", "rb") as src:
        for line in src:
            digest.update(line)
            rec = json.loads(line)
            keys = tuple(r.address(key) for key in rec.get("q", ()))
            values = tuple(rec.get("expected", ()))
            changes = tuple((r.address(k), v) for k, v in rec.get("writes", ()))
            row = r.Row(
                rec["b"], rec["txi"], rec["i"], rec.get("tx", ""), "", keys, (), values
            )
            assert row.version() > stamp and (keys or changes)
            assert len(keys) <= 1 and tuple(oracle.get(k, 0) for k in keys) == values
            caller, payer = rec.get("caller", ""), rec.get("payer", "")
            if keys:
                assert len(r.address(caller)) == len(r.address(payer)) == 20
            for k, v in changes:
                assert type(v) is int and v in (0, 1)
                if v:
                    oracle[k] = v
                else:
                    oracle.pop(k, None)
            events.append((row, caller, payer, changes))
            stamp = row.version()
    with gzip.open(data / "final.json.gz", "rt") as src:
        assert oracle == {r.address(k): v for k, v in json.load(src).items()}
    return initial, events, digest.hexdigest()


def query(row, who, arm, client, sender, state, publisher):
    start = r.NOW()
    state.sender = sender
    sender.state = state
    client.memo.begin(row.q)
    prep = r.NOW() - start
    subscribe = 0
    if arm == "pickle-demand":
        start = r.NOW()
        publisher.subscribe(who, (row.q[0][0],), state)
        subscribe = r.NOW() - start
    record = adaptive_fused.execute(row, client, sender, state, {})
    return (
        record["request_B"],
        record["reply_B"],
        record["client_ns"] + prep,
        record["server_ns"] + subscribe,
    )


def run(initial, events, digest, split, rep):
    start = r.NOW()
    state = ServingState(initial)
    build = r.NOW() - start
    root0 = state.root.hex()
    totals = {arm: Counter() for arm in ARMS}
    start = r.NOW()
    publisher = pickle_port.Publisher()
    totals["pickle-demand"]["setup_ns"] += r.NOW() - start
    sessions = {}
    grouped = defaultdict(Counter)
    tails = defaultdict(list)
    n = edits = update_ns = 0
    path = OUT / f"{split}-{rep}-queries.csv.gz"
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wt", compresslevel=1) as f:
        log = csv.writer(f)
        log.writerow(
            (
                "query_id",
                "block",
                "txi",
                "leg",
                "session",
                "arm",
                "request_B",
                "reply_B",
                "client_ns",
                "server_ns",
                "wall_ns",
            )
        )
        for row, caller, payer, changes in events:
            if row.q:
                who = caller if split == "caller" else payer
                if who not in sessions:
                    pool = sessions[who] = {}
                    for arm in ARMS:
                        start = r.NOW()
                        pool[arm] = clients(arm, publisher)
                        totals[arm]["setup_ns"] += r.NOW() - start
                wire = {}
                for arm in r.round_robin(ARMS, n + rep):
                    client, sender = sessions[who][arm]
                    start = perf_counter_ns()
                    req, res, client_ns, server_ns = query(
                        row, who, arm, client, sender, state, publisher
                    )
                    wall = perf_counter_ns() - start
                    log.writerow(
                        (
                            n,
                            row.b,
                            row.txi,
                            row.i,
                            who,
                            arm,
                            req,
                            res,
                            client_ns,
                            server_ns,
                            wall,
                        )
                    )
                    a = totals[arm]
                    a.update(
                        {
                            "request_B": req,
                            "reply_B": res,
                            "client_ns": client_ns,
                            "server_ns": server_ns,
                        }
                    )
                    a["peak_B"] = max(client.peak, a["peak_B"])
                    tails[arm].append(wall)
                    wire[arm] = (req, res)
                assert wire["compact-frontier"] == wire["pickle-demand"]
                deep = sum(wire["compact-deep"])
                for arm, parts in wire.items():
                    diff = sum(parts) - deep
                    grouped[who, arm].update(
                        {
                            "calls": 1,
                            "saved_B": diff,
                            "bytes": sum(parts),
                            "ours_wins": int(diff > 0),
                            "ties": int(diff == 0),
                            "ours_losses": int(diff < 0),
                        }
                    )
                n += 1
            if changes:
                start = r.NOW()
                state.update(changes)
                updated = r.NOW()
                publisher.update(state, changes)
                totals["pickle-demand"]["publisher_update_ns"] += r.NOW() - updated
                update_ns += updated - start
                edits += 1
    with gzip.open(DATA / "final.json.gz", "rt") as src:
        final = {r.address(k): value for k, value in json.load(src).items()}
    assert state.root == auth.State(final).root
    rows = []
    for arm in ARMS:
        a = totals[arm]
        assert a["peak_B"] <= r.LIMIT
        size = a["request_B"] + a["reply_B"]
        assert size == sum(grouped[who, arm]["bytes"] for who in sessions)
        online = a["client_ns"] + a["server_ns"]
        rows.append(
            {
                "split": split,
                "rep": rep,
                "arm": arm,
                "calls": n,
                "sessions": len(sessions),
                "edit_groups": edits,
                "bytes": size,
                "request_B": a["request_B"],
                "reply_B": a["reply_B"],
                "peak_B": a["peak_B"],
                "client_ns": a["client_ns"],
                "server_ns": a["server_ns"],
                "setup_ns": a["setup_ns"],
                "index_build_ns": build,
                "index_update_ns": update_ns,
                "publisher_update_ns": a["publisher_update_ns"],
                "online_ns": online,
                "total_ns": online
                + build
                + update_ns
                + a["setup_ns"]
                + a["publisher_update_ns"],
                "p95_ns": sorted(tails[arm])[ceil(0.95 * n) - 1],
                "shared_patch_B": publisher.patch_B if arm == "pickle-demand" else 0,
                "shared_issued_B": publisher.issued_B if arm == "pickle-demand" else 0,
                "initial_root": root0,
                "final_root": state.root.hex(),
                "input_sha256": digest,
            }
        )
    tmp.replace(path)
    bench.write_csv(OUT / f"{split}-{rep}.csv", rows)
    bench.write_csv(
        OUT / f"{split}-{rep}-sessions.csv",
        [{"session": who, "arm": arm, **v} for (who, arm), v in grouped.items()],
    )


def summarize():
    summary = []
    for split in ("caller", "payer"):
        runs = []
        fingerprints = set()
        census = set()
        for rep in range(3):
            with (OUT / f"{split}-{rep}.csv").open() as src:
                data = {row["arm"]: row for row in csv.DictReader(src)}
            assert set(data) == set(ARMS)
            h = sha256()
            counts = Counter()
            lengths = defaultdict(Counter)
            with gzip.open(OUT / f"{split}-{rep}-queries.csv.gz", "rt") as src:
                ordered = {}
                for row in csv.DictReader(src):
                    arm = row["arm"]
                    i = int(row["query_id"])
                    assert counts[arm] == i
                    counts[arm] += 1
                    parts = tuple(
                        row[k]
                        for k in (
                            "block",
                            "txi",
                            "leg",
                            "session",
                            "request_B",
                            "reply_B",
                        )
                    )
                    ordered[arm] = parts
                    lengths[arm].update(
                        {k: int(row[k]) for k in ("request_B", "reply_B")}
                    )
                    if len(ordered) == len(ARMS):
                        h.update(json.dumps([ordered[arm] for arm in ARMS]).encode())
                        ordered.clear()
                assert not ordered
            fingerprints.add(h.hexdigest())
            for arm in ARMS:
                assert counts[arm] == int(data[arm]["calls"])
                assert all(v == int(data[arm][k]) for k, v in lengths[arm].items())
                census.add(
                    tuple(
                        data[arm][k]
                        for k in (
                            "calls",
                            "sessions",
                            "edit_groups",
                            "initial_root",
                            "final_root",
                            "input_sha256",
                        )
                    )
                )
            runs.append(data)
        assert len(fingerprints) == len(census) == 1
        with (OUT / f"{split}-0-sessions.csv").open() as src:
            by_session = list(csv.DictReader(src))
        for arm in ARMS:
            peers = [d[arm] for d in runs]
            first = peers[0]
            sums = Counter()
            for row in by_session:
                if row["arm"] == arm:
                    sums.update(
                        {
                            k: int(row[k])
                            for k in (
                                "ours_wins",
                                "ties",
                                "ours_losses",
                                "saved_B",
                                "calls",
                            )
                        }
                    )
            assert sums["calls"] == int(first["calls"])
            assert (
                sums["ours_wins"] + sums["ties"] + sums["ours_losses"] == sums["calls"]
            )
            for k in (
                "bytes",
                "peak_B",
                "request_B",
                "reply_B",
                "shared_issued_B",
                "shared_patch_B",
            ):
                assert len({p[k] for p in peers}) == 1
            diff = [
                (int(d["compact-deep"]["total_ns"]) - int(d[arm]["total_ns"])) / 1e6
                for d in runs
            ]
            summary.append(
                {
                    "split": split,
                    "arm": arm,
                    "request_B": first["request_B"],
                    "reply_B": first["reply_B"],
                    "bytes": first["bytes"],
                    "peak_B": first["peak_B"],
                    **sums,
                    "saved_pct": 100 * sums["saved_B"] / int(first["bytes"]),
                    "online_ms": median(int(p["online_ns"]) for p in peers) / 1e6,
                    "cpu_total_ms": median(int(p["total_ns"]) for p in peers) / 1e6,
                    "deep_minus_cpu_ms": median(diff),
                    "diff_min_ms": min(diff),
                    "diff_max_ms": max(diff),
                    "p95_us": median(int(p["p95_ns"]) for p in peers) / 1e3,
                }
            )
    bench.write_csv(OUT / "summary.csv", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("split", choices=("caller", "payer", "summarize"))
    parser.add_argument("--rep", default=0, type=int, choices=range(3))
    args = parser.parse_args()
    if args.split == "summarize":
        summarize()
    else:
        with patch.object(r, "DOMAIN", DOMAIN):
            run(*read_inputs(), args.split, args.rep)
