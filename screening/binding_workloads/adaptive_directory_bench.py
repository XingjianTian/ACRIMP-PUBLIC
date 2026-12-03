"""Per-caller or shared reliable sessions on the real sequence of registry reads."""

import argparse
import gzip
import json
from collections import Counter

from screening.daily_binding import auth
from screening.daily_binding import replay as r

from . import adaptive_directory as directory
from . import (
    adaptive_fused,
    adaptive_journal,
    bench,
    full90,
    native_full,
    policies,
    rival,
)

OUT = r.ROOT / "results/adaptive-directory"


class ServingState(auth.State):
    def top_proof(self, prefixes):
        self.sender.scopes = tuple(sorted(prefixes))
        return super().top_proof(prefixes)


def rows(window, split):
    if window == "72h":
        _, data = r.inputs()
        if split:
            raise ValueError("caller split requires matched raw 90-day frames")
        for row in data:
            yield row, "shared", [row.writes] if row.writes else []
        return
    days = native_full.NEW / "days"
    for day in range(90):
        lookup = {}
        if split:
            with gzip.open(days / f"{day:02}-calls.jsonl.gz") as f:
                for line in f:
                    record = json.loads(line)
                    block = record["header"]["number"]
                    for t in record["traces"]:
                        key = (block, t["transactionIndex"], tuple(t["traceAddress"]))
                        assert key not in lookup
                        lookup[key] = t["action"]["from"]
        with gzip.open(native_full.NEW / "decoded" / f"{day:02}-reads.jsonl.gz") as f:
            for line in f:
                d = json.loads(line)
                row = r.Row(
                    d["b"],
                    d["txi"],
                    d["i"],
                    d["tx"],
                    d["kind"],
                    tuple(map(r.address, d["q"])),
                    (),
                    tuple(d["expected"]),
                )
                edits = [
                    [(r.address(k), v) for k, v in d[field]]
                    for field in ("writes", "tentative", "undo")
                    if d.get(field)
                ]
                who = lookup[(row.b, row.txi, tuple(d["path"]))] if split else "shared"
                yield row, who, edits


def run(window, split, arms, rep):
    mapping = full90.initial() if window == "90d" else r.inputs()[0]
    t = r.NOW()
    state = ServingState(mapping)
    build = r.NOW() - t
    sessions = {}
    runstats = {name: Counter() for name in arms}
    per_caller = {}
    updates = 0
    calls = 0
    for row, who, edits in rows(window, split):
        if who not in sessions:
            pool = sessions[who] = {}
            for name in arms:
                t = r.NOW()
                c = policies.make_client("points", 65535)
                if name == "legacy":
                    m = r.NodeMemo(True)
                else:
                    mode = name.removeprefix("fused-")
                    m = (
                        adaptive_journal.Journal(mode)
                        if mode.startswith("journal-")
                        else directory.Memo(mode)
                    )
                    base = c.memo.cost()
                    c.memo = (
                        adaptive_journal.Journal(mode)
                        if mode.startswith("journal-")
                        else directory.Memo(mode)
                    )
                    c.size += c.memo.cost() - base
                    c.peak = c.size
                pool[name] = (c, m)
                per_caller[who, name] = Counter()
                runstats[name]["setup_ns"] += r.NOW() - t
                assert c.peak <= r.LIMIT
        for name in r.round_robin(arms, calls + rep):
            c, m = sessions[who][name]
            t = r.NOW()
            state.sender = m
            if name != "legacy":
                c.memo.begin(row.q)
                m.state = state
            setup = r.NOW() - t
            execute = (
                adaptive_fused.execute
                if name.startswith("fused-")
                else rival.execute_ref
            )
            rec = execute(row, c, m, state, {})
            per_caller[who, name].update(
                bytes=rec["request_B"] + rec["reply_B"], calls=1
            )
            a = runstats[name]
            a["client_ns"] += setup
            for k in ("client_ns", "server_ns", "request_B", "reply_B"):
                a[k] += rec[k]
            a["peak_B"] = max(a["peak_B"], c.peak)
        if edits:
            t = r.NOW()
            for edit in edits:
                state.update(edit)
            updates += r.NOW() - t
        calls += 1
        if calls % 100000 == 0:
            print(window, split, calls, flush=True)
    assert calls == (577552 if window == "90d" else 2012)
    out = []
    for name, a in runstats.items():
        out.append(
            dict(
                arm=name,
                calls=calls,
                sessions=len(sessions),
                rep=rep,
                build_ns=build,
                update_ns=updates,
                bytes=a["request_B"] + a["reply_B"],
                total_ns=build
                + updates
                + a["client_ns"]
                + a["server_ns"]
                + a["setup_ns"],
                **a,
            )
        )
    if split:
        bench.write_csv(
            OUT / f"{window}-by-caller-{rep}.csv",
            [dict(caller=k, arm=n, **v) for (k, n), v in per_caller.items()],
        )
    bench.write_csv(OUT / f"{window}-{'caller' if split else 'shared'}-{rep}.csv", out)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("window", choices=("72h", "90d"))
    p.add_argument("--caller", action="store_true")
    p.add_argument("--rep", type=int, default=0)
    p.add_argument(
        "--arms",
        nargs="+",
        default=["legacy", "frontier", "whole", "min", "deep", "deep-min"],
    )
    args = p.parse_args()
    run(args.window, args.caller, args.arms, args.rep)
