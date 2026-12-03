"""Run the frozen ACRIMP comparator alone at a chosen cache ceiling."""
import argparse
import csv
import gzip
import json
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from screening.daily_binding import replay as r
from . import hybrid_engine, hybrid_farcaster4k, independent_replay, page4k_index, paper_pickle_bench, smallpage_usdc


def inputs(workload):
    if workload == "farcaster":
        with gzip.open(paper_pickle_bench.HOLDOUT / "initial.json.gz", "rt") as src:
            initial = {r.address(k): v for k, v in json.load(src).items()}
        return initial, paper_pickle_bench.input_rows("new72h")
    initial, events, _ = independent_replay.read_inputs()
    return initial, ((row, caller if workload == "caller" else payer, [changes] if changes else [])
                     for row, caller, payer, changes in events)


def run(workload, limit, rep):
    directory = r.ROOT / "results/hybrid-4k"
    archived = "farcaster-0" if workload == "farcaster" else f"smallpage-cached-{workload}-0"
    with (directory / (archived + ".csv")).open() as f:
        ref = next(row for row in csv.DictReader(f) if row["arm"] == "rent")
    initial, events = inputs(workload)
    domain = r.DOMAIN if workload == "farcaster" else independent_replay.DOMAIN
    sessions = {}
    start = r.NOW()
    state = page4k_index.Index(initial)
    build = r.NOW() - start
    start = r.NOW()
    book = hybrid_engine.PriceBook(initial, workload != "farcaster")
    view = hybrid_farcaster4k.EditView(state)
    setup = r.NOW() - start
    first_root = state.root.hex()
    assert first_root == ref["initial_root"]
    update = query = request = reply = peak = reads = groups = buys = full_reads = 0
    min_snapshot = book.snapshot_bytes
    max_credit = 0
    wire = sha256()
    with page4k_index.codec(), patch.object(r, "DOMAIN", domain), patch.object(r, "LIMIT", limit), \
         patch.object(smallpage_usdc.roster, "Client", smallpage_usdc.CachedFullClient):
        for row, who, edits in events:
            if row.q:
                if who not in sessions:
                    start = r.NOW()
                    sessions[who] = hybrid_engine.Session("rent", limit)
                    setup += r.NOW() - start
                start = r.NOW()
                rec = sessions[who].query(row, state, book, domain)
                query += r.NOW() - start
                peak = max(peak, rec["peak_B"])
                assert peak <= limit
                request += rec["request_B"]
                reply += rec["reply_B"]
                buys += rec["enter_n"]
                full_reads += rec["full_n"]
                reads += 1
                max_credit = max(max_credit, sessions[who].credit)
                wire.update(rec["request_B"].to_bytes(4) + rec["reply_B"].to_bytes(4))
            for edit in edits:
                start = r.NOW()
                book.observe(edit, view)
                state.update(edit)
                update += r.NOW() - start
                min_snapshot = min(min_snapshot, book.snapshot_bytes)
                groups += 1
    assert state.root.hex() == ref["final_root"]
    assert reads == (60634 if workload == "farcaster" else 20354)
    assert groups == (14246 if workload == "farcaster" else 126)
    if limit == 1 << 20:
        assert (request, reply, peak) == tuple(int(ref[k]) for k in ("request_B", "reply_B", "peak_B"))
    return dict(workload=workload, limit_B=limit, rep=rep, reads=reads, writes=groups,
                sessions=len(sessions), request_B=request, reply_B=reply, bytes=request+reply,
                peak_B=peak, enter_n=buys, full_reads=full_reads, max_credit_B=max_credit,
                min_snapshot_B=min_snapshot, build_ns=build, setup_ns=setup,
                update_ns=update, query_ns=query, total_ns=build+setup+update+query,
                wire_lengths_sha256=wire.hexdigest(), initial_root=first_root, final_root=state.root.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=["farcaster", "caller", "payer"])
    parser.add_argument("budget_kib", type=int)
    parser.add_argument("rep", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = run(args.workload, args.budget_kib * 1024, args.rep)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(result["workload"], result["limit_B"], result["bytes"], result["total_ns"], flush=True)
