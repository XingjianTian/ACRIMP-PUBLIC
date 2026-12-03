"""Give the compact cached proof exactly the same frozen snapshot router as ACRIMP."""
import argparse
import csv
from contextlib import ExitStack
from time import perf_counter
from types import SimpleNamespace
from unittest.mock import patch

from screening.daily_binding import replay as r
from . import (compact_audit, fresh72_replay, hybrid_engine, hybrid_farcaster4k,
               independent_replay, native_jmt_proofcache, page4k_index, smallpage_usdc)

OUT = r.ROOT / "results/compact-audit"


def compact_local(row, client, sender, state, history):
    record, peak = compact_audit.exchange("batch-cache", (client, sender), row, state)
    assert peak == client.peak
    # Session.query adds router dispatch time here; this bench times the complete call.
    record["server_ns"] = 0
    return record


def inputs(workload):
    if workload == "fresh":
        mapping, trace = fresh72_replay.load_trace(fresh72_replay.INPUT)
        return mapping, [(row, caller, [edits] if edits else []) for row, caller, edits in trace]
    mapping, events = native_jmt_proofcache.inputs(workload)
    return mapping, list(events)


def reference(workload):
    source = {"fresh": "fresh72/paired-runs.csv", "farcaster":"hybrid-4k/farcaster-0.csv"}.get(
        workload, f"hybrid-4k/smallpage-cached-{workload}-0.csv")
    with (r.ROOT / "results" / source).open() as f:
        result = next(x for x in csv.DictReader(f) if x["arm"] == "rent")
    if workload == "farcaster":
        result["queries"] = result["calls"]
    return result


def run(workload, arm, rep, mapping, events, ref):
    boolean = workload in ("caller", "payer")
    domain = independent_replay.DOMAIN if boolean else r.DOMAIN
    with ExitStack() as stack:
        stack.enter_context(page4k_index.codec())
        stack.enter_context(patch.object(r, "DOMAIN", domain))
        stack.enter_context(patch.object(smallpage_usdc.roster, "Client", smallpage_usdc.CachedFullClient))
        if arm == "cmp-router":
            factory = SimpleNamespace(clients=lambda *args: compact_audit.setup("batch-cache"))
            interface = SimpleNamespace(execute=compact_local)
            stack.enter_context(patch.object(hybrid_engine, "paper_pickle_bench", factory))
            stack.enter_context(patch.object(hybrid_engine, "adaptive_fused", interface))
        wall = perf_counter()
        tick = r.NOW()
        state = page4k_index.Index(mapping)
        build_ns = r.NOW()-tick
        tick = r.NOW()
        sessions = {}
        book = hybrid_engine.PriceBook(mapping, boolean)
        view = hybrid_farcaster4k.EditView(state)
        setup_ns = r.NOW()-tick
        assert state.root.hex() == ref["initial_root"]
        update_ns = query_ns = reads = edits_n = buys = full = peak = request = reply = first_buy = 0
        for row, caller, edits in events:
            if row is not None and row.q:
                if caller not in sessions:
                    tick = r.NOW()
                    sessions[caller] = hybrid_engine.Session("rent", r.LIMIT)
                    setup_ns += r.NOW()-tick
                tick = r.NOW()
                rec = sessions[caller].query(row, state, book, domain)
                query_ns += r.NOW()-tick
                reads += 1
                buys += rec["enter_n"]
                if rec["enter_n"] and first_buy == 0:
                    first_buy = reads
                full += rec["full_n"]
                request += rec["request_B"]
                reply += rec["reply_B"]
                peak = max(peak, rec["peak_B"])
            for edit in edits:
                tick = r.NOW()
                book.observe(edit, view)
                state.update(edit)
                update_ns += r.NOW()-tick
                edits_n += 1
        wall_s = perf_counter()-wall
    assert state.root.hex() == ref["final_root"]
    assert (reads, edits_n, len(sessions)) == tuple(int(ref[k]) for k in ("queries", "edits", "sessions"))
    assert peak <= r.LIMIT
    if not boolean:
        assert buys == full == 0
    if arm == "proofcache":
        assert (request, reply, peak) == tuple(int(ref[k]) for k in ("request_B", "reply_B", "peak_B"))
    return dict(workload=workload, arm=arm, rep=rep, queries=reads, updates=edits_n, sessions=len(sessions),
                request_B=request, reply_B=reply, bytes=request+reply, peak_B=peak, enter_n=buys,
                full_n=full, first_snapshot_query=first_buy, build_ns=build_ns, setup_ns=setup_ns,
                query_ns=query_ns, update_ns=update_ns, total_ns=build_ns+setup_ns+query_ns+update_ns,
                replay_wall_s=round(wall_s,5), final_root=state.root.hex())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("workload", choices=("caller", "payer", "fresh", "farcaster"))
    args = p.parse_args()
    mapping, events = inputs(args.workload)
    ref = reference(args.workload)
    OUT.mkdir(exist_ok=True)
    path = OUT / f"router-{args.workload}.csv"
    rows = []
    for rep in range(3):
        arms = ["cmp-router", "proofcache"]
        if rep % 2:
            arms.reverse()
        for arm in arms:
            row = run(args.workload, arm, rep, mapping, events, ref)
            rows.append(row)
            print(arm, rep, row["bytes"], row["enter_n"], row["total_ns"]/1e9, flush=True)
    for arm in arms:
        assert len({(q["request_B"], q["reply_B"], q["enter_n"], q["peak_B"], q["full_n"])
                    for q in rows if q["arm"] == arm}) == 1
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as f:
        w = csv.DictWriter(f,fieldnames=rows[0])
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


if __name__ == "__main__":
    main()
