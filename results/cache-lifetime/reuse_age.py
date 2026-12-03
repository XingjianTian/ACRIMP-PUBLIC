"""Instrumented separately: age of selected internal nodes at their first direct reuse."""
import csv
import sys
from collections import Counter
from pathlib import Path

D = Path(__file__).resolve().parent
ROOT = D.parents[1]
sys.path.insert(0, str(ROOT))
from screening.binding_workloads import adaptive_directory as directory, fresh72_replay as fresh
from screening.binding_workloads import fresh72_reuse, page4k_index, paper_pickle_bench


def run(initial, events, period):
    state = page4k_index.Index(initial)
    h = fresh72_reuse.History()
    sessions, seconds, epochs = {}, [None], [0] * 512
    last = clears = deep_bytes = leaf_bytes = 0
    for row, who, edits in events:
        if edits:
            touched = set()
            for key, _ in edits:
                n = 256 + key[0]
                while n and n not in touched:
                    touched.add(n)
                    n //= 2
            before = {n: directory.current(state, n) for n in touched}
            state.update(edits)
            for n in touched:
                epochs[n] += before[n] != directory.current(state, n)
            continue
        block = int.from_bytes(row.version()[:4], "big")
        sec = 2 * (block - 112034650)
        epoch = sec // (86400 * period) if period else 0
        if epoch != last:
            assert epoch == last + 1
            sessions.clear()
            h.pending.clear()
            last = epoch
            clears += 1
        if who not in sessions:
            sessions[who] = tuple(paper_pickle_bench.clients(m, None) for m in ("compact-deep", "compact-leaf"))
        seq = len(seconds)
        seconds.append(sec)
        a,b = h.exchange(row, who, state, *sessions[who], seq, epochs)
        deep_bytes += a
        leaf_bytes += b
    assert clears == (29//period if period else 0)
    ages = Counter()
    for x in h.assets:
        then = x["first_direct"]
        age = seconds[then]-seconds[x["seq"]] if then else None
        assert age is None or (age >= 0 and (not period or age < period*86400))
        k = "not_directly_reused" if age is None else ("under_1min" if age<60 else "1min_to_1h" if age<3600 else "1h_to_1d" if age<86400 else "at_least_1d")
        ages[k] += 1
    return dict(reset_days=period,deep_B=deep_bytes,leaf_B=leaf_bytes,selections=len(h.assets),
                direct_use_queries=h.counter["first_use_queries"], **{k:ages[k] for k in ("under_1min","1min_to_1h","1h_to_1d","at_least_1d","not_directly_reused")})


if __name__ == "__main__":
    initial, events = fresh.load_trace(ROOT / "work/cache-lifetime/inputs.tsv")
    with page4k_index.codec():
        rows = [run(initial,events,t) for t in (0,1,3,7)]
    with (D/"reuse-age.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f,fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
