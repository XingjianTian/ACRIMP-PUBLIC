"""Chronological Farcaster, matched 4 KiB physical pages, common verification target."""

import argparse
import csv
import gzip
import json
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from statistics import median
from time import perf_counter_ns

import numpy as np

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import adaptive_fused, bench, external_profile, pickle_port, policies, rival
from . import page4k_index as ix
from . import page4k_v2 as v2
from . import paper_pickle_bench as frozen

OUT = frozen.OUT.parent / "page4k"
PAGE = ("fixed", "sparse-wire", "compact-cache")
ARMS = (
    *PAGE,
    "fresh-points",
    "cached-points",
    "pickle-demand",
    "compact-leaf",
    "compact-deep",
)
TOTAL = (
    "request_B",
    "reply_B",
    "client_ns",
    "server_ns",
    "rounds",
    "fetches",
    "stale_fetches",
    "page_payload_B",
)


def selfcheck():
    base = bytes.fromhex("1234" + "00" * 17)
    a, b, absent = (base + bytes([tail]) for tail in (5, 9, 7))
    other = bytes.fromhex("12a4" + "00" * 18)
    state = ix.Index({a: 4, b: 19, other: 22})
    path = [a, b, absent, other]
    rows = state.point_proof(a[0], path)
    sr, found = ix.recover(a[0], path, rows)
    assert sr == state.shard_root(a[0]) and found == {a: 4, b: 19, absent: 0, other: 22}
    root = state.root
    broken = rows[:-1] + bytes([rows[-1] ^ 1])
    assert ix.recover(a[0], path, broken)[0] != sr
    raw = state.images[ix.page_id(a)]
    try:
        ix.logical(raw[:-1] + b"\1")
    except ValueError:
        pass
    else:
        raise AssertionError("accepted malformed page padding")
    # A forged record is rejected by the Merkle root before the result-cache commit.
    bad_state = ix.Index({a: 4})
    idx = ix.page_id(a)
    bad_state.images[idx] = ix.image(auth.encode_page({a: 99}))
    cold = v2.Cache("fixed")
    try:
        v2.run(
            r.Row(1, 0, 0, "", "", (a,), (), (4,)), cold, r.NodeMemo(True), bad_state
        )
    except ValueError as exc:
        assert str(exc) == "invalid page witness" and cold.pages[idx] is None
    else:
        raise AssertionError("forged full page accepted")
    with ix.codec():
        for mode in PAGE:
            client, sender = v2.Cache(mode), r.NodeMemo(True)
            for n, (fid, change) in enumerate(
                [(4, [(a, 17)]), (17, [(a, 0)]), (0, [(a, 4)]), (4, [])]
            ):
                row = r.Row(n, 0, 0, "", "", tuple(path), (), (fid, 19, 0, 22))
                v2.run(row, client, sender, state)
                state.update(change)
            assert state.root == root
    for key in (bytes(20), b"\xff" * 20):
        digest, vals = ix.recover(key[0], [key], state.point_proof(key[0], [key]))
        assert digest == state.shard_root(key[0]) and vals[key] == 0


def run(rep):
    selfcheck()
    with (frozen.OUT / "new72h-0.csv").open() as f:
        oracle = next(csv.DictReader(f))
    with gzip.open(frozen.HOLDOUT / "initial.json.gz", "rt") as f:
        mapping = {r.address(k): v for k, v in json.load(f).items()}
    started = r.NOW()
    state = ix.Index(mapping)
    build = r.NOW() - started
    root0 = state.root.hex()
    stats = {arm: Counter() for arm in ARMS}
    sessions = {}
    tick = r.NOW()
    publisher = pickle_port.Publisher()
    stats["pickle-demand"]["setup_ns"] += r.NOW() - tick
    updates = edits_n = keys_n = 0
    trace = sha256()
    previous = b""
    path = OUT / f"run-{rep}-queries.csv.gz"
    tmp = path.with_suffix(".tmp")
    with ix.codec(), gzip.open(tmp, "wt", newline="", compresslevel=1) as f:
        writer = csv.writer(f)
        writer.writerow(("query_id", "arm", *TOTAL, "wall_ns"))
        for seq, (row, who, edits) in enumerate(frozen.input_rows("new72h")):
            token = row.version()
            assert (
                token > previous
                and tuple(mapping.get(k, 0) for k in row.q) == row.truth
            )
            previous = token
            trace.update(token + r.address(who) + bytes([len(row.q)]) + b"".join(row.q))
            keys_n += len(row.q)
            if who not in sessions:
                sessions[who] = {}
                for arm in ARMS:
                    tick = r.NOW()
                    if arm in PAGE:
                        pair = v2.Cache(arm), r.NodeMemo(True)
                    elif arm == "fresh-points":
                        pair = None, None
                    elif arm == "cached-points":
                        pair = policies.make_client("points", 65535), r.NodeMemo(True)
                    else:
                        pair = frozen.clients(arm, publisher)
                    sessions[who][arm] = pair
                    stats[arm]["setup_ns"] += r.NOW() - tick
            for arm in r.round_robin(ARMS, seq + rep):
                client, sender = sessions[who][arm]
                begin = perf_counter_ns()
                if arm in PAGE:
                    rec = v2.run(row, client, sender, state)
                elif arm == "fresh-points":
                    rec = external_profile.fresh_points(row, state)
                elif arm == "cached-points":
                    rec = rival.execute_ref(row, client, sender, state, {})
                else:
                    tick = r.NOW()
                    state.sender = sender
                    sender.state = state
                    client.memo.begin(row.q)
                    setup = r.NOW() - tick
                    sub = 0
                    if arm == "pickle-demand":
                        tick = r.NOW()
                        publisher.subscribe(who, tuple(r.group(row.q)), state)
                        sub = r.NOW() - tick
                    rec = adaptive_fused.execute(row, client, sender, state, {})
                    rec["client_ns"] += setup
                    rec["server_ns"] += sub
                wall = perf_counter_ns() - begin
                rec.setdefault("rounds", 1)
                counts = stats[arm]
                for k in TOTAL:
                    counts[k] += rec.get(k, 0)
                peak = client.peak if client is not None else 0
                assert peak <= r.LIMIT
                counts["peak_B"] = max(counts["peak_B"], peak)
                writer.writerow((seq, arm, *(rec.get(k, 0) for k in TOTAL), wall))
            for edit in edits:
                trace.update(bytes([len(edit)]))
                for k, v in edit:
                    trace.update(k + v.to_bytes(8, "big"))
                    if v:
                        mapping[k] = v
                    else:
                        mapping.pop(k, None)
                tick = r.NOW()
                state.update(edit)
                updates += r.NOW() - tick
                tick = r.NOW()
                publisher.update(state, edit)
                stats["pickle-demand"]["publisher_update_ns"] += r.NOW() - tick
                edits_n += 1
            trace.update(b"\0")
    assert (seq + 1, keys_n, len(sessions), edits_n) == (60634, 60865, 25, 14246)
    assert trace.hexdigest() == oracle["input_sha256"]
    assert state.root == ix.Index(mapping).root
    result = []
    for arm, c in stats.items():
        result.append(
            dict(
                arm=arm,
                rep=rep,
                calls=seq + 1,
                keys=keys_n,
                sessions=len(sessions),
                edits=edits_n,
                bytes=c["request_B"] + c["reply_B"],
                total_ns=sum(
                    c[k]
                    for k in (
                        "setup_ns",
                        "client_ns",
                        "server_ns",
                        "publisher_update_ns",
                    )
                )
                + build
                + updates,
                build_ns=build,
                update_ns=updates,
                max_page_used=state.max_used,
                initial_root=root0,
                final_root=state.root.hex(),
                trace_sha256=trace.hexdigest(),
                **c,
            )
        )
    fixed, sparse = stats["fixed"], stats["sparse-wire"]
    assert fixed["fetches"] == sparse["fetches"] and fixed["rounds"] == sparse["rounds"]
    assert (
        fixed["reply_B"] - sparse["reply_B"]
        == fixed["page_payload_B"] - sparse["page_payload_B"]
    )
    tmp.replace(path)
    bench.write_csv(OUT / f"run-{rep}.csv", result)


def summarize():
    runs = []
    for rep in range(3):
        with (OUT / f"run-{rep}.csv").open() as f:
            rows = {r["arm"]: r for r in csv.DictReader(f)}
        with gzip.open(OUT / f"run-{rep}-queries.csv.gz", "rt") as f:
            times = {arm: [] for arm in ARMS}
            sums = {arm: Counter() for arm in ARMS}
            for row in csv.DictReader(f):
                a = row["arm"]
                assert int(row["query_id"]) == len(times[a])
                times[a].append(int(row["wall_ns"]))
                sums[a].update({k: int(row[k]) for k in TOTAL})
        for a, row in rows.items():
            assert len(times[a]) == 60634 and all(
                sums[a][k] == int(row[k]) for k in TOTAL
            )
            row["p95_us"] = np.percentile(times[a], 95, method="inverted_cdf") / 1000
        runs.append(rows)
    out = []
    for arm in ARMS:
        reps = [run[arm] for run in runs]
        base = reps[0]
        for k in (
            "trace_sha256",
            "initial_root",
            "final_root",
            "bytes",
            "request_B",
            "reply_B",
            "peak_B",
            "fetches",
            "stale_fetches",
            "rounds",
            "page_payload_B",
            "max_page_used",
        ):
            assert len({x[k] for x in reps}) == 1
        vals = {
            k: int(base[k])
            for k in (
                "bytes",
                "request_B",
                "reply_B",
                "peak_B",
                "fetches",
                "stale_fetches",
                "rounds",
                "page_payload_B",
                "max_page_used",
            )
        }
        out.append(
            dict(
                arm=arm,
                **vals,
                mean_rounds=vals["rounds"] / 60634,
                saved_pct=100
                * (1 - int(runs[0]["compact-deep"]["bytes"]) / vals["bytes"]),
                p95_us=median(r["p95_us"] for r in reps),
                total_cpu_s=median(int(r["total_ns"]) for r in reps) / 1e9,
                online_cpu_s=median(
                    int(r["client_ns"]) + int(r["server_ns"]) for r in reps
                )
                / 1e9,
                deep_minus_total_cpu_s=median(
                    int(run["compact-deep"]["total_ns"]) - int(run[arm]["total_ns"])
                    for run in runs
                )
                / 1e9,
            )
        )
    bench.write_csv(OUT / "summary.csv", out)


def audit():
    selfcheck()
    with gzip.open(frozen.HOLDOUT / "initial.json.gz", "rt") as f:
        final = {r.address(k): v for k, v in json.load(f).items()}
    for _, _, edits in frozen.input_rows("new72h"):
        for edit in edits:
            for k, v in edit:
                if v:
                    final[k] = v
                else:
                    final.pop(k, None)
    checked = absent = 0
    with gzip.open(frozen.HOLDOUT / "final-changed-eth-calls.jsonl.gz", "rt") as f:
        for line in f:
            key, value = json.loads(line)
            assert final.get(r.address(key), 0) == value
            checked += 1
            absent += value == 0
    assert (checked, absent) == (14376, 201)
    rebuilt = ix.Index(final).root.hex()
    with (OUT / "run-0.csv").open() as f:
        assert all(r["final_root"] == rebuilt for r in csv.DictReader(f))
    fields = (
        "query_id",
        "request_B",
        "reply_B",
        "rounds",
        "fetches",
        "stale_fetches",
        "page_payload_B",
    )
    with ExitStack() as handles:
        readers = [
            csv.DictReader(
                handles.enter_context(gzip.open(OUT / f"run-{n}-queries.csv.gz", "rt"))
            )
            for n in range(3)
        ]
        for qid in range(60634):
            clusters = []
            for reader in readers:
                cluster = {}
                for _ in ARMS:
                    row = next(reader)
                    assert int(row["query_id"]) == qid
                    cluster[row["arm"]] = tuple(row[f] for f in fields)
                assert set(cluster) == set(ARMS)
                clusters.append(cluster)
            assert clusters[0] == clusters[1] == clusters[2]
        assert all(next(reader, None) is None for reader in readers)
    (OUT / "checks.json").write_text(
        json.dumps(
            {
                "validated_query_method_repetitions": 60634 * len(ARMS) * 3,
                "unique_query_method_pairs": 60634 * len(ARMS),
                "checked_end_block": 116052249,
                "final_eth_call_keys": checked,
                "final_absent_keys": absent,
                "final_root": rebuilt,
                "selfcheck": "tampered sibling, forged page, padding, present, absent, multi-key, empty page, delete and restore",
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["run", "summary", "selfcheck", "audit"])
    parser.add_argument("rep", type=int, nargs="?", default=0)
    args = parser.parse_args()
    if args.mode == "run":
        run(args.rep)
    elif args.mode == "summary":
        summarize()
    elif args.mode == "audit":
        audit()
    else:
        selfcheck()
