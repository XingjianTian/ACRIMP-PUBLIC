"""Replay the frozen full/deep selector and all 4 KiB Farcaster controls, paired."""

import argparse
import csv
import gzip
import json
from collections import Counter
from hashlib import sha256
from statistics import median

from screening.daily_binding import replay as r

from . import (
    adaptive_fused,
    bench,
    external_profile,
    hybrid_engine,
    pickle_port,
    policies,
    rival,
)
from . import page4k_bench as old
from . import page4k_index as ix
from . import page4k_v2 as pages
from . import paper_pickle_bench as frozen

OUT = frozen.OUT.parent / "hybrid-4k"
SELECTORS = ("capacity", "count", "rent")
ARMS = tuple(dict.fromkeys((*old.ARMS, *frozen.ARMS, *SELECTORS)))
COLUMNS = (
    "request_B",
    "reply_B",
    "rounds",
    "control_B",
    "full_n",
    "enter_n",
    "exit_n",
    "fetches",
    "stale_fetches",
    "page_payload_B",
)


class EditView:
    """Give PriceBook the 256 logical shard views over the actual 4096-page index."""

    def __init__(self, state):
        self.index = state
        self.pages = (self,) * 256
        self.mapping = self

    def get(self, key, default):
        return self.index.pages[ix.page_id(key)].mapping.get(key, default)


def setup(arm, pub):
    if arm in SELECTORS:
        return hybrid_engine.Session(arm)
    if arm in old.PAGE:
        return pages.Cache(arm), r.NodeMemo(True)
    if arm == "fresh-points":
        return None, None
    if arm == "cached-points":
        return policies.make_client("points", 65535), r.NodeMemo(True)
    return frozen.clients(arm, pub)


def exchange(arm, session, who, row, state, book, pub):
    if arm in SELECTORS:
        record = session.query(row, state, book, r.DOMAIN)
        return record, record["peak_B"]
    client, sender = session
    if arm in old.PAGE:
        record = pages.run(row, client, sender, state)
    elif arm == "fresh-points":
        record = external_profile.fresh_points(row, state)
    elif arm == "cached-points":
        record = rival.execute_ref(row, client, sender, state, {})
    else:
        state.sender, sender.state = sender, state
        client.memo.begin(row.q)
        if arm == "pickle-demand":
            pub.subscribe(who, tuple(r.group(row.q)), state)
        record = adaptive_fused.execute(row, client, sender, state, {})
    return record, client.peak if client else 0


def run(rep):
    with gzip.open(frozen.HOLDOUT / "initial.json.gz", "rt") as f:
        mapping = {r.address(key): v for key, v in json.load(f).items()}
    t = r.NOW()
    state = ix.Index(mapping)
    build = r.NOW() - t
    t = r.NOW()
    book, edit_view = hybrid_engine.PriceBook(mapping, False), EditView(state)
    book_cost = r.NOW() - t
    t = r.NOW()
    publisher = pickle_port.Publisher()
    pub_cost = r.NOW() - t
    first_root = state.root.hex()
    sessions = {}
    stats = {a: Counter() for a in ARMS}
    updates = keys = edits_n = 0
    smallest = book.snapshot_bytes
    digest = sha256()
    previous = b""
    path = OUT / f"farcaster-{rep}-queries.csv.gz"
    tmp = path.with_suffix(".tmp")
    with ix.codec(), gzip.open(tmp, "wt", compresslevel=1, newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            (
                "seq",
                "arm",
                *COLUMNS,
                "query_cpu_ns",
                "client_probe_ns",
                "server_probe_ns",
            )
        )
        for seq, (row, who, edits) in enumerate(frozen.input_rows("new72h")):
            pos = row.version()
            assert (
                previous < pos
                and tuple(edit_view.get(k, 0) for k in row.q) == row.truth
            )
            previous = pos
            assert not book.fits(r.LIMIT)
            digest.update(pos + r.address(who) + bytes([len(row.q)]) + b"".join(row.q))
            keys += len(row.q)
            if who not in sessions:
                sessions[who] = {}
                for arm in ARMS:
                    t = r.NOW()
                    sessions[who][arm] = setup(arm, publisher)
                    stats[arm]["setup_ns"] += r.NOW() - t
            shift = (seq + rep) % len(ARMS)
            for arm in ARMS[shift:] + ARMS[:shift]:
                t = r.NOW()
                record, peak = exchange(
                    arm, sessions[who][arm], who, row, state, book, publisher
                )
                elapsed = r.NOW() - t
                assert peak <= r.LIMIT
                record.setdefault("rounds", 1)
                fields = [record.get(k, 0) for k in COLUMNS]
                acc = stats[arm]
                for k, v in zip(COLUMNS, fields, strict=True):
                    acc[k] += v
                acc["peak_B"] = max(acc["peak_B"], peak)
                acc["query_cpu_ns"] += elapsed
                acc["client_probe_ns"] += record["client_ns"]
                acc["server_probe_ns"] += record["server_ns"]
                writer.writerow(
                    (
                        seq,
                        arm,
                        *fields,
                        elapsed,
                        record["client_ns"],
                        record["server_ns"],
                    )
                )
            for edit in edits:
                digest.update(bytes([len(edit)]))
                for k, v in edit:
                    digest.update(k + v.to_bytes(8, "big"))
                    if v:
                        mapping[k] = v
                    else:
                        mapping.pop(k, None)
                t = r.NOW()
                book.observe(edit, edit_view)
                book_cost += r.NOW() - t
                assert book.members == len(mapping)
                smallest = min(smallest, book.snapshot_bytes)
                t = r.NOW()
                state.update(edit)
                updates += r.NOW() - t
                t = r.NOW()
                publisher.update(state, edit)
                pub_cost += r.NOW() - t
                edits_n += 1
            digest.update(b"\0")
    assert (seq + 1, keys, edits_n, len(sessions)) == (60634, 60865, 14246, 25)
    assert state.root == ix.Index(mapping).root
    with (old.OUT / f"run-{rep}.csv").open() as f:
        reference = list(csv.DictReader(f))
    assert all(
        (first_root, state.root.hex(), digest.hexdigest())
        == (v["initial_root"], v["final_root"], v["trace_sha256"])
        for v in reference
    )
    for base in reference:
        assert all(
            stats[base["arm"]][k] == int(base[k])
            for k in (
                "request_B",
                "reply_B",
                "rounds",
                "fetches",
                "stale_fetches",
                "page_payload_B",
                "peak_B",
            )
        )
    rows = []
    for arm, acc in stats.items():
        specific = (
            book_cost if arm in SELECTORS else pub_cost if arm == "pickle-demand" else 0
        )
        total = build + updates + acc["setup_ns"] + acc["query_cpu_ns"] + specific
        rows.append(
            dict(
                arm=arm,
                rep=rep,
                **acc,
                bytes=acc["request_B"] + acc["reply_B"],
                total_ns=total,
                build_ns=build,
                updates_ns=updates,
                specific_setup_and_writes_ns=specific,
                calls=seq + 1,
                keys=keys,
                edits=edits_n,
                sessions=len(sessions),
                smallest_table_payload_B=smallest,
                initial_root=first_root,
                final_root=state.root.hex(),
                trace_sha256=digest.hexdigest(),
            )
        )
    tmp.replace(path)
    bench.write_csv(OUT / f"farcaster-{rep}.csv", rows)
    print("finished", rep, flush=True)


def summaries():
    runs = []
    checked = 0
    for rep in range(3):
        with (OUT / f"farcaster-{rep}.csv").open() as f:
            run = {v["arm"]: v for v in csv.DictReader(f)}
        assert set(run) == set(ARMS)
        rolling = sha256()
        with (
            gzip.open(OUT / f"farcaster-{rep}-queries.csv.gz", "rt") as f,
            gzip.open(old.OUT / f"run-{rep}-queries.csv.gz", "rt") as g,
        ):
            current, earlier = csv.DictReader(f), csv.DictReader(g)
            for seq in range(60634):
                cluster = {}
                for _ in ARMS:
                    row = next(current)
                    assert int(row["seq"]) == seq and row["arm"] not in cluster
                    cluster[row["arm"]] = row
                assert set(cluster) == set(ARMS)
                for _ in old.ARMS:
                    original = next(earlier)
                    assert int(original["query_id"]) == seq
                    same = cluster[original["arm"]]
                    for field in (
                        "request_B",
                        "reply_B",
                        "rounds",
                        "fetches",
                        "stale_fetches",
                        "page_payload_B",
                    ):
                        assert same[field] == original[field]
                    checked += 1
                for arm in ARMS:
                    rolling.update(
                        (",".join(cluster[arm][k] for k in COLUMNS) + "\n").encode()
                    )
            assert next(current, None) is None and next(earlier, None) is None
        if rep == 0:
            expected = rolling.digest()
        else:
            assert expected == rolling.digest()
        runs.append(run)
    rows = []
    for arm in ARMS:
        reps = [run[arm] for run in runs]
        rent = [run["rent"] for run in runs]
        for key in (
            *COLUMNS,
            "peak_B",
            "bytes",
            "smallest_table_payload_B",
            "trace_sha256",
            "initial_root",
            "final_root",
        ):
            assert len({row[key] for row in reps}) == 1
        whole = [int(row["total_ns"]) for row in reps]
        rows.append(
            dict(
                arm=arm,
                bytes=int(reps[0]["bytes"]),
                cpu_s=median(whole) / 1e9,
                saved_vs_arm_pct=100
                * (1 - int(rent[0]["bytes"]) / int(reps[0]["bytes"])),
                rent_minus_arm_ms=median(
                    int(target["total_ns"]) - measured
                    for target, measured in zip(rent, whole, strict=True)
                )
                / 1e6,
                **{
                    k: int(reps[0][k])
                    for k in (*COLUMNS, "peak_B", "smallest_table_payload_B")
                },
                cpu_min_s=min(whole) / 1e9,
                cpu_max_s=max(whole) / 1e9,
            )
        )
    bench.write_csv(OUT / "farcaster-summary.csv", rows)
    (OUT / "farcaster-checks.json").write_text(
        json.dumps(
            {
                "rotations": len(runs),
                "arms": len(ARMS),
                "authenticated_reads": 60634 * len(ARMS) * len(runs),
                "frozen_query_wire_matches": checked,
                "unchanged_decisions_hash": expected.hex(),
                "trace_sha256": runs[0]["rent"]["trace_sha256"],
                "initial_root": runs[0]["rent"]["initial_root"],
                "final_root": runs[0]["rent"]["final_root"],
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("0", "1", "2", "summary"))
    mode = parser.parse_args().mode
    if mode == "summary":
        summaries()
    else:
        run(int(mode))
