"""Holdout replay for full-page, standard point, and canonical py-trie controls."""

import argparse
import csv
import gzip
import hmac
import json
import sys
from collections import Counter
from hashlib import sha256
from statistics import median
from time import perf_counter_ns

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import (
    adaptive_fused,
    bench,
    policies,
    rival,
    v2cache,
)
from . import (
    paper_pickle_bench as experiment,
)
from .adaptive_directory_bench import ServingState

OUT = r.ROOT / "results/performance-profile"
BINARY = ("v2fs-page-port", "fresh-points", "cached-points")
FIELDS = ("request_B", "reply_B", "client_ns", "server_ns", "roundtrips", "wall_ns")


def fresh_points(row, state):
    t = r.NOW()
    request = row.version() + r.U16.pack(len(row.q)) + b"".join(row.q)
    s = r.NOW()
    wire = r.Reader(request)
    pos = wire.take(r.POS.size)
    n = r.U16.unpack(wire.take(2))[0]
    groups = r.group([wire.take(20) for _ in range(n)])
    wire.done()
    header = pos + state.root
    packet = header + hmac.digest(r.KEY, r.DOMAIN + header, "sha256")
    packet += r.framed(state.top_proof(groups)) + b"".join(
        r.framed(state.point_proof(prefix, keys)) for prefix, keys in groups.items()
    )
    c = r.NOW()
    wire = r.Reader(packet)
    signed = wire.take(r.POS.size + 32)
    if signed[: r.POS.size] != row.version() or not hmac.compare_digest(
        wire.take(32), hmac.digest(r.KEY, r.DOMAIN + signed, "sha256")
    ):
        raise ValueError("bad checkpoint")
    local = r.group(row.q)
    roots = auth.verify_top(signed[r.POS.size :], local, wire.frame())
    values = {}
    for prefix, keys in local.items():
        values.update(auth.verify_points(prefix, roots[prefix], keys, wire.frame()))
    wire.done()
    end = r.NOW()
    if tuple(values[k] for k in row.q) != row.truth:
        raise ValueError("bad point answer")
    return {
        "request_B": len(request),
        "reply_B": len(packet),
        "client_ns": s - t + end - c,
        "server_ns": c - s,
    }


def run(mode, rep):
    if mode in ("mpt", "paired"):
        from . import rival_mpt as mpt

        mpt.selfcheck()
    arms = ("pytrie-mpt",) if mode == "mpt" else BINARY
    if mode == "paired":
        arms = (*BINARY, "compact-deep", "pytrie-mpt")
    with (experiment.OUT / "new72h-0.csv").open() as f:
        oracle = next(csv.DictReader(f))
    with gzip.open(experiment.HOLDOUT / "initial.json.gz", "rt") as f:
        mapping = {r.address(k): v for k, v in json.load(f).items()}
    start = r.NOW()
    if mode != "mpt":
        state = auth.State(mapping)
        build = r.NOW() - start
    if mode != "binary":
        start = r.NOW()
        trie = mpt.bulk(mapping)
        mpt_build = r.NOW() - start
    if mode == "paired":
        # The published protocol tracks the queried directory scopes. Both views
        # use the same mutable pages and directory arrays, with a single index bill.
        scoped = object.__new__(ServingState)
        scoped.pages, scoped.top = state.pages, state.top
    del mapping
    if mode != "mpt":
        binary_root0 = state.root.hex()
    if mode != "binary":
        mpt_root0 = trie.root_hash.hex()
    mpt_updates = 0
    stats = {arm: Counter() for arm in arms}
    pool = {}
    trace = sha256()
    keys = groups = updates = 0
    stamp = b""
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"external-{mode}-{rep}-queries.csv.gz"
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wt", compresslevel=1, newline="") as f:
        csvout = csv.writer(f)
        csvout.writerow(
            ("query_id", "block", "tx_index", "call_index", "caller", "arm", *FIELDS)
        )
        for i, (row, who, edits) in enumerate(experiment.input_rows("new72h")):
            version = row.version()
            assert version > stamp
            stamp = version
            trace.update(
                version + r.address(who) + bytes([len(row.q)]) + b"".join(row.q)
            )
            keys += len(row.q)
            if who not in pool:
                pool[who] = {}
                for arm in arms:
                    start = r.NOW()
                    if arm == "pytrie-mpt":
                        pair = mpt.Cache(), mpt.Cache(True)
                        peak = (
                            sum(sys.getsizeof(v) for v in vars(pair[0]).values()) + 8192
                        )
                    elif arm == "compact-deep":
                        pair = experiment.clients(arm, None)
                        peak = pair[0].peak
                    elif arm == "v2fs-page-port":
                        pair = v2cache.PageCache(), r.NodeMemo(True)
                        peak = pair[0].peak
                    elif arm == "cached-points":
                        pair = policies.make_client("points", 65535), r.NodeMemo(True)
                        peak = pair[0].peak
                    else:
                        pair, peak = (None, None), 0
                    pool[who][arm] = pair
                    stats[arm]["setup_ns"] += r.NOW() - start
                    stats[arm]["client_peak_B"] = max(stats[arm]["client_peak_B"], peak)
            for arm in r.round_robin(arms, i + rep):
                client, sender = pool[who][arm]
                start = perf_counter_ns()
                if arm == "pytrie-mpt":
                    record = mpt.exchange(row, trie, client, sender)
                elif arm == "compact-deep":
                    setup_start = r.NOW()
                    scoped.sender = sender
                    sender.state = scoped
                    client.memo.begin(row.q)
                    setup = r.NOW() - setup_start
                    record = adaptive_fused.execute(row, client, sender, scoped, {})
                    record["client_ns"] += setup
                    record["peak_cache_B"] = client.peak
                elif arm == "v2fs-page-port":
                    record = v2cache.run(row, client, sender, state)
                elif arm == "cached-points":
                    record = rival.execute_ref(row, client, sender, state, {})
                else:
                    record = fresh_points(row, state)
                record["wall_ns"] = perf_counter_ns() - start
                access = record.get("access_exchanges", 0)
                record["roundtrips"] = 1 + access + int(access > 0)
                csvout.writerow(
                    (i, row.b, row.txi, row.i, who, arm, *(record[k] for k in FIELDS))
                )
                total = stats[arm]
                for field in (
                    *FIELDS,
                    "nodes",
                    "full_payload_B",
                    "fetches",
                    "access_exchanges",
                ):
                    total[field] += record.get(field, 0)
                total["client_peak_B"] = max(
                    total["client_peak_B"], record.get("peak_cache_B", 0)
                )
            for edit in edits:
                trace.update(bytes([len(edit)]))
                for k, v in edit:
                    trace.update(k + v.to_bytes(8, "big"))
                start = r.NOW()
                if mode != "binary":
                    for k, v in edit:
                        if v:
                            trie.set(k, mpt.integer(v))
                        else:
                            trie.delete(k)
                    mpt_updates += r.NOW() - start
                if mode != "mpt":
                    start = r.NOW()
                    state.update(edit)
                    updates += r.NOW() - start
                groups += 1
            trace.update(b"\x00")
    assert (i + 1, keys, len(pool), groups) == (60634, 60865, 25, 14246)
    assert trace.hexdigest() == oracle["input_sha256"]
    if mode != "mpt":
        assert (binary_root0, state.root.hex()) == (
            oracle["initial_root"],
            oracle["final_root"],
        )
    if mode == "paired":
        assert scoped.root == state.root
        assert sum(stats["compact-deep"][k] for k in ("request_B", "reply_B")) == int(
            oracle["bytes"]
        )
    result = []
    for arm, counts in stats.items():
        assert counts["client_peak_B"] <= r.LIMIT
        if arm == "pytrie-mpt":
            build_cost, update_cost, root0, root1 = (
                mpt_build,
                mpt_updates,
                mpt_root0,
                trie.root_hash.hex(),
            )
        else:
            build_cost, update_cost, root0, root1 = (
                build,
                updates,
                binary_root0,
                state.root.hex(),
            )
        result.append(
            dict(
                window="new72h",
                rep=rep,
                arm=arm,
                calls=i + 1,
                keys=keys,
                sessions=len(pool),
                edit_groups=groups,
                bytes=counts["request_B"] + counts["reply_B"],
                **counts,
                index_build_ns=build_cost,
                index_update_ns=update_cost,
                total_ns=build_cost
                + update_cost
                + sum(counts[k] for k in ("setup_ns", "client_ns", "server_ns")),
                input_sha256=trace.hexdigest(),
                initial_root=root0,
                final_root=root1,
            )
        )
    tmp.replace(path)
    bench.write_csv(OUT / f"external-{mode}-{rep}.csv", result)


def summarize():
    """Read back the delivered query logs and check census, wire, and CPU totals."""
    import numpy as np

    rows = []
    projections = []
    for mode in ("binary", "mpt"):
        by_arm = {}
        for rep in range(3):
            base = OUT / f"external-{mode}-{rep}"
            with base.with_suffix(".csv").open() as f:
                totals = {row["arm"]: row for row in csv.DictReader(f)}
            arrays = {
                arm: np.empty((60634, len(FIELDS)), dtype=np.int64) for arm in totals
            }
            next_query = Counter()
            with gzip.open(str(base) + "-queries.csv.gz", "rt") as f:
                for q in csv.DictReader(f):
                    arm = q["arm"]
                    idx = next_query[arm]
                    assert int(q["query_id"]) == idx
                    arrays[arm][idx] = [int(q[field]) for field in FIELDS]
                    next_query[arm] += 1
            for arm, rec in totals.items():
                assert next_query[arm] == 60634
                arr = arrays[arm]
                assert list(arr.sum(axis=0)) == [int(rec[field]) for field in FIELDS]
                raw = {
                    k: int(rec[k])
                    for k in (
                        "bytes",
                        "request_B",
                        "reply_B",
                        "client_peak_B",
                        "roundtrips",
                        "client_ns",
                        "server_ns",
                        "index_build_ns",
                        "index_update_ns",
                        "setup_ns",
                        "total_ns",
                        "full_payload_B",
                        "fetches",
                        "nodes",
                        "access_exchanges",
                    )
                }
                raw["online_ns"] = raw["client_ns"] + raw["server_ns"]
                raw["mean_roundtrips"] = raw["roundtrips"] / next_query[arm]
                raw["multi_exchange_calls"] = int((arr[:, 4] > 1).sum())
                raw["p50_us"], raw["p95_us"], raw["p99_us"] = np.percentile(
                    arr[:, 5] / 1000, [50, 95, 99], method="inverted_cdf"
                )
                by_arm.setdefault(arm, []).append(raw)
                for rate, delay in ((1, 40), (10, 40), (100, 5)):
                    latency = (
                        arr[:, 5] / 1e6
                        + arr[:, 4] * delay
                        + (arr[:, 0] + arr[:, 1]) * 8 / (1000 * rate)
                    )
                    p50, p95, p99 = np.percentile(
                        latency, [50, 95, 99], method="inverted_cdf"
                    )
                    projections.append(
                        {
                            "window": "new72h",
                            "rep": rep,
                            "arm": arm,
                            "mbps": rate,
                            "rtt_ms": delay,
                            "calls": len(arr),
                            "mean_ms": latency.mean(),
                            "p50_ms": p50,
                            "p95_ms": p95,
                            "p99_ms": p99,
                        }
                    )
        for arm, reps in by_arm.items():
            static = (
                "bytes",
                "request_B",
                "reply_B",
                "client_peak_B",
                "roundtrips",
                "nodes",
                "fetches",
                "full_payload_B",
                "access_exchanges",
                "multi_exchange_calls",
            )
            assert all(len({row[k] for row in reps}) == 1 for k in static)
            rows.append(
                dict(
                    arm=arm,
                    calls=60634,
                    repeats=len(reps),
                    **{
                        field: median([row[field] for row in reps]) for field in reps[0]
                    },
                )
            )
    bench.write_csv(OUT / "external-summary.csv", rows)
    bench.write_csv(OUT / "external-projection.csv", projections)


def paired_summary():
    """Compare CPU inside the same replay; check each query's bytes against its independent run."""
    import numpy as np

    by_arm = {}
    for rep in range(3):
        path = OUT / f"external-paired-{rep}"
        with path.with_suffix(".csv").open() as f:
            totals = {row["arm"]: row for row in csv.DictReader(f)}
        independent = {}
        expected = {arm: np.empty((60634, 2), dtype=np.int64) for arm in totals}
        for src in (
            f"external-binary-{rep}",
            f"external-mpt-{rep}",
            f"timing-new72h-{rep}",
        ):
            paired_root = src.startswith("external-")
            path_src = OUT / (src + ("-queries.csv.gz" if paired_root else ".csv.gz"))
            if paired_root:
                with (OUT / (src + ".csv")).open() as f:
                    independent.update({row["arm"]: row for row in csv.DictReader(f)})
            count = Counter()
            with gzip.open(path_src, "rt") as f:
                for row in csv.DictReader(f):
                    arm = row["arm"]
                    if arm in expected:
                        idx = int(row["query_id"])
                        assert idx == count[arm]
                        expected[arm][idx] = [
                            int(row["request_B"]),
                            int(row["reply_B"]),
                        ]
                        count[arm] += 1
            assert count and set(count.values()) == {60634}
        sums = {arm: Counter() for arm in totals}
        with gzip.open(str(path) + "-queries.csv.gz", "rt") as f:
            for row in csv.DictReader(f):
                arm = row["arm"]
                counters = sums[arm]
                idx = int(row["query_id"])
                assert idx == counters["calls"]
                assert tuple(expected[arm][idx]) == (
                    int(row["request_B"]),
                    int(row["reply_B"]),
                )
                for k in FIELDS:
                    counters[k] += int(row[k])
                counters["calls"] += 1
        reference = totals["compact-deep"]
        for arm, row in totals.items():
            assert all(sums[arm][k] == int(row[k]) for k in (*FIELDS, "calls"))
            if arm in independent:
                assert all(
                    row[k] == independent[arm][k]
                    for k in (
                        "initial_root",
                        "final_root",
                        "input_sha256",
                        "bytes",
                        "roundtrips",
                        "client_peak_B",
                    )
                )
            if arm != "pytrie-mpt":
                assert all(
                    row[k] == reference[k]
                    for k in (
                        "initial_root",
                        "final_root",
                        "index_build_ns",
                        "index_update_ns",
                    )
                )
            rec = {}
            for k in (
                "total_ns",
                "client_ns",
                "server_ns",
                "index_build_ns",
                "index_update_ns",
            ):
                rec[k] = int(row[k])
                rec["ours_minus_" + k] = int(reference[k]) - int(row[k])
            rec["online_ns"] = rec["client_ns"] + rec["server_ns"]
            rec["ours_minus_online_ns"] = (
                rec["ours_minus_client_ns"] + rec["ours_minus_server_ns"]
            )
            by_arm.setdefault(arm, []).append(rec)
    summary = []
    for arm, reps in by_arm.items():
        out = {"arm": arm, "repeats": len(reps)}
        for field in reps[0]:
            values = [r[field] for r in reps]
            out[field] = median(values)
            if field == "ours_minus_total_ns":
                out["ours_minus_total_ns_min"], out["ours_minus_total_ns_max"] = (
                    min(values),
                    max(values),
                )
        summary.append(out)
    bench.write_csv(OUT / "external-paired-summary.csv", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument(
        "mode", choices=("binary", "mpt", "paired", "summary", "paired-summary")
    )
    parser.add_argument("rep", type=int, nargs="?", default=0)
    args = parser.parse_args()
    if args.mode == "summary":
        summarize()
    elif args.mode == "paired-summary":
        paired_summary()
    else:
        run(args.mode, args.rep)
