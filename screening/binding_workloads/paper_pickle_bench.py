"""Replay fixed, query-authenticated policies against PICKLE with matched wire and CPU."""

import argparse
import csv
import gzip
import json
from collections import Counter
from hashlib import sha256
from statistics import median

from screening.daily_binding import replay as r

from . import adaptive_directory as directory
from . import adaptive_directory_bench as prior
from . import adaptive_fused, adaptive_journal, bench, full90, policies

OUT = r.ROOT / "results/pickle-comparison"
HOLDOUT = r.ROOT / "data/raw/farcaster-pickle-holdout"
ARMS = (
    "compact-deep",
    "compact-leaf",
    "compact-whole",
    "journal-frontier-4",
    "compact-depth4",
    "compact-frontier",
    "pickle-demand",
)


def input_rows(window):
    if window == "original90d":
        yield from prior.rows("90d", True)
        return
    for day in range(3):
        with gzip.open(HOLDOUT / "decoded" / f"{day:02}-reads.jsonl.gz", "rt") as f:
            for line in f:
                rec = json.loads(line)
                row = r.Row(
                    rec["b"],
                    rec["txi"],
                    rec["i"],
                    rec["tx"],
                    rec["kind"],
                    tuple(map(r.address, rec["q"])),
                    (),
                    tuple(rec["expected"]),
                )
                if not 115922650 <= row.b < 116052250 or not row.q:
                    raise ValueError("out-of-range holdout row")
                edits = [
                    [(r.address(k), v) for k, v in rec[field]]
                    for field in ("writes", "tentative", "undo")
                    if rec.get(field)
                ]
                yield row, rec["caller"], edits


def clients(arm, publisher):
    from . import pickle_port

    if arm == "pickle-demand":
        factory = pickle_port.Memo
    elif arm.startswith("journal-"):

        def factory():
            return adaptive_journal.Journal(arm)
    else:

        def factory():
            return directory.Memo(arm)

    client = policies.make_client("points", 65535)
    old_size = client.memo.cost()
    client.memo = factory()
    sender = factory()
    if arm == "pickle-demand":
        sender.publisher = publisher
    client.size += client.memo.cost() - old_size
    client.peak = client.size
    return client, sender


def run(window, rep):
    from . import pickle_port

    if window == "original90d":
        mapping = full90.initial()
    else:
        with gzip.open(HOLDOUT / "initial.json.gz", "rt") as f:
            mapping = {r.address(k): v for k, v in json.load(f).items()}
        assert len(mapping) == 326989
    start = r.NOW()
    state = prior.ServingState(mapping)
    build = r.NOW() - start
    root0 = state.root.hex()
    bytes_by = {}
    stats = {arm: Counter() for arm in ARMS}
    start = r.NOW()
    pub = pickle_port.Publisher()
    stats["pickle-demand"]["setup_ns"] = r.NOW() - start
    pool = {}
    updates = 0
    edit_groups = 0
    items = 0
    stamp = b""
    digest = sha256()
    for index, (row, who, edits) in enumerate(input_rows(window)):
        pos = row.version()
        assert pos > stamp and len(row.q) == len(row.truth)
        stamp = pos
        digest.update(pos + r.address(who) + bytes([len(row.q)]) + b"".join(row.q))
        for sequence in edits:
            digest.update(bytes([len(sequence)]))
            for k, v in sequence:
                digest.update(k + v.to_bytes(8, "big"))
        digest.update(b"\x00")
        items += len(row.q)
        if who not in pool:
            pool[who] = {}
            for arm in ARMS:
                start = r.NOW()
                pool[who][arm] = clients(arm, pub)
                stats[arm]["setup_ns"] += r.NOW() - start
                bytes_by[who, arm] = Counter()
        for arm in r.round_robin(ARMS, index + rep):
            client, sender = pool[who][arm]
            t = r.NOW()
            state.sender = sender
            sender.state = state
            client.memo.begin(row.q)
            setup = r.NOW() - t
            maintenance = 0
            if arm == "pickle-demand":
                t = r.NOW()
                pub.subscribe(who, tuple(sorted({k[0] for k in row.q})), state)
                maintenance = r.NOW() - t
            record = adaptive_fused.execute(row, client, sender, state, {})
            a = stats[arm]
            a["client_ns"] += setup + record["client_ns"]
            a["server_ns"] += record["server_ns"]
            a["subscription_ns"] += maintenance
            for key in ("request_B", "reply_B"):
                a[key] += record[key]
            a["client_peak_B"] = max(a["client_peak_B"], client.peak)
            c = bytes_by[who, arm]
            c["bytes"] += record["request_B"] + record["reply_B"]
            c["calls"] += 1
        for edit in edits:
            t = r.NOW()
            state.update(edit)
            updates += r.NOW() - t
            t = r.NOW()
            pub.update(state, edit)
            stats["pickle-demand"]["map_update_ns"] += r.NOW() - t
            edit_groups += 1
        if (index + 1) % 100000 == 0:
            print(window, rep, index + 1, flush=True)
    calls = index + 1
    if window == "original90d":
        assert (calls, items, len(pool)) == (577552, 583378, 50)
    if window == "new72h":
        assert (calls, items, len(pool), edit_groups) == (60634, 60865, 25, 14246)
    results = []
    for arm, a in stats.items():
        total = a["request_B"] + a["reply_B"]
        assert sum(bytes_by[who, arm]["bytes"] for who in pool) == total
        assert a["client_peak_B"] <= r.LIMIT
        results.append(
            dict(
                window=window,
                rep=rep,
                arm=arm,
                calls=calls,
                keys=items,
                sessions=len(pool),
                edit_groups=edit_groups,
                bytes=total,
                **a,
                index_build_ns=build,
                index_update_ns=updates,
                total_ns=build
                + updates
                + a["setup_ns"]
                + a["client_ns"]
                + a["server_ns"]
                + a["map_update_ns"]
                + a["subscription_ns"],
                shared_issued_B=pub.issued_B if arm == "pickle-demand" else 0,
                shared_patch_B=pub.patch_B if arm == "pickle-demand" else 0,
                max_shared_positions=pub.max_positions if arm == "pickle-demand" else 0,
                input_sha256=digest.hexdigest(),
                initial_root=root0,
                final_root=state.root.hex(),
            )
        )
    lookup = {r["arm"]: r for r in results}
    assert lookup["pickle-demand"]["bytes"] == lookup["compact-frontier"]["bytes"]
    if window == "original90d":
        assert lookup["compact-deep"]["bytes"] == 186016420
    OUT.mkdir(parents=True, exist_ok=True)
    bench.write_csv(
        OUT / f"{window}-{rep}-callers.csv",
        [
            dict(caller=who, arm=arm, **counts)
            for (who, arm), counts in bytes_by.items()
        ],
    )
    bench.write_csv(OUT / f"{window}-{rep}.csv", results)


def summarize():
    rows = []
    pairs = []
    for window in ("original90d", "new72h"):
        groups = {arm: [] for arm in ARMS}
        for rep in range(3):
            with (OUT / f"{window}-{rep}.csv").open() as f:
                values = list(csv.DictReader(f))
            assert [x["arm"] for x in values] == list(ARMS)
            for x in values:
                groups[x["arm"]].append(x)
        for field in (
            "calls",
            "keys",
            "edit_groups",
            "sessions",
            "input_sha256",
            "initial_root",
            "final_root",
        ):
            assert len({x[field] for group in groups.values() for x in group}) == 1
        for arm, group in groups.items():
            for field in (
                "bytes",
                "request_B",
                "reply_B",
                "shared_patch_B",
                "client_peak_B",
                "max_shared_positions",
            ):
                assert len({x[field] for x in group}) == 1
            first = group[0]
            rows.append(
                {
                    "window": window,
                    "arm": arm,
                    "calls": first["calls"],
                    "sessions": first["sessions"],
                    "request_B": first["request_B"],
                    "reply_B": first["reply_B"],
                    "bytes": first["bytes"],
                    "median_cpu_s": median(int(x["total_ns"]) for x in group) / 1e9,
                    "client_peak_B": first["client_peak_B"],
                    "shared_patch_B": first["shared_patch_B"],
                    "max_shared_positions": first["max_shared_positions"],
                }
            )
            for rep, (candidate, opponent) in enumerate(
                zip(groups["compact-deep"], group, strict=True)
            ):
                pairs.append(
                    {
                        "window": window,
                        "opponent": arm,
                        "rep": rep,
                        "saved_B": int(opponent["bytes"]) - int(candidate["bytes"]),
                        "candidate_extra_cpu_s": (
                            int(candidate["total_ns"]) - int(opponent["total_ns"])
                        )
                        / 1e9,
                    }
                )
    assert rows[0]["calls"] == "577552"
    bench.write_csv(OUT / "summary.csv", rows)
    bench.write_csv(OUT / "paired.csv", pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("window", choices=("original90d", "new72h", "summarize"))
    parser.add_argument("--rep", type=int, default=0)
    args = parser.parse_args()
    if args.window == "summarize":
        summarize()
    else:
        run(args.window, args.rep)
