"""Replay the unchanged rent router on the chronological Farcaster I/Q/W export."""
import argparse
import csv
from pathlib import Path

from screening.daily_binding import replay as r
from . import hybrid_engine, hybrid_farcaster4k, page4k_index

INPUT = r.ROOT / "data/raw/farcaster-next72h/inputs.tsv"
OUT = r.ROOT / "results/fresh72"


def load_trace(path):
    mapping, events = {}, []
    last = b""
    with Path(path).open() as stream:
        for line in stream:
            fields = line.rstrip("\n").split("\t")
            if fields[0] == "I":
                key = r.address(fields[1])
                if events or key in mapping:
                    raise ValueError("late or duplicate initial entry")
                mapping[key] = int(fields[2])
                continue
            pairs = tuple((r.address(k), int(v)) for k, v in
                          (item.split("=") for item in fields[-1].split(",")))
            if fields[0] == "W":
                events.append((None, None, pairs))
            elif fields[0] == "Q":
                pos = bytes.fromhex(fields[1])
                if pos <= last:
                    raise ValueError("query out of order")
                last = pos
                keys, values = zip(*pairs)
                row = r.Row(*r.POS.unpack(pos), "", "query", keys, (), values)
                events.append((row, r.address(fields[2]), ()))
            else:
                raise ValueError("unknown record")
    return mapping, events


def replay(initial, events):
    start = r.NOW()
    state = page4k_index.Index(initial)
    build = r.NOW() - start
    start = r.NOW()
    book = hybrid_engine.PriceBook(initial, False)
    view = hybrid_farcaster4k.EditView(state)
    sessions = {}
    setup = r.NOW() - start
    query = update = request = reply = peak = full = count = writes = 0
    with page4k_index.codec():
        for row, who, edits in events:
            if edits:
                start = r.NOW()
                book.observe(edits, view)
                state.update(edits)
                update += r.NOW() - start
                writes += 1
                continue
            if who not in sessions:
                start = r.NOW()
                sessions[who] = hybrid_engine.Session("rent", r.LIMIT)
                setup += r.NOW() - start
            start = r.NOW()
            result = sessions[who].query(row, state, book, r.DOMAIN)
            query += r.NOW() - start
            request += result["request_B"]
            reply += result["reply_B"]
            peak = max(peak, result["peak_B"])
            full += result["full_n"]
            count += 1
    return dict(arm="rent", queries=count, writes=writes, sessions=len(sessions),
                request_B=request, reply_B=reply, bytes=request+reply, peak_B=peak,
                full=full, build_ns=build, setup_ns=setup, query_ns=query, update_ns=update,
                total_ns=build+setup+query+update, final_root=state.root.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=INPUT)
    parser.add_argument("--output", type=Path, default=OUT / "rent.csv")
    args = parser.parse_args()
    initial, events = load_trace(args.input)
    with args.output.open("w") as out:
        for rep in range(3):
            rec = dict(rep=rep, **replay(initial, events))
            if rep == 0:
                writer = csv.DictWriter(out, fieldnames=rec)
                writer.writeheader()
            writer.writerow(rec)
            out.flush()
