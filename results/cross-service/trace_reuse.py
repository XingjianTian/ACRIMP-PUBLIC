"""Trace realized first reuse separately from (and reconcile to) the timed replay."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from unittest.mock import patch

from screening.binding_workloads import adaptive_directory as directory
from screening.binding_workloads import cross_service_confirmation as bench
from screening.binding_workloads import fresh72_reuse, hybrid_farcaster4k, page4k_index as ix
from screening.daily_binding import auth, replay as r

OUT = Path(__file__).resolve().parent


def inspect(path, name):
    meta = json.loads((OUT / f"bench-{name}-runs.json").read_text())
    with (OUT / f"bench-{name}-summary.csv").open() as f:
        gold = {(row["group"], row["arm"]): int(row["bytes"]) for row in csv.DictReader(f)}
    assert meta["key_bytes"] == 20 and meta["slot_offset"] == 18
    with ix.codec(), patch.object(auth, "VALUE_BYTES", meta["value_bytes"]), patch.object(
        r, "DOMAIN", ("proofcache-cross-service-v1/" + name).encode()
    ):
        initial, events = bench.read_trace(path)
        state = ix.Index(initial)
        hist = fresh72_reuse.History()
        epochs = [0] * 512
        stats = defaultdict(Counter)
        sessions = {}
        frames = {}
        seq = 0
        for row, client, group, edits in events:
            if edits:
                touched = set()
                for key, _ in edits:
                    node = 256 + key[0]
                    while node and node not in touched:
                        touched.add(node)
                        node //= 2
                before = {n: directory.current(state, n) for n in touched}
                state.update(edits)
                for n in touched:
                    epochs[n] += before[n] != directory.current(state, n)
                continue
            seq += 1
            frames[seq] = (group, row.q, row.version().hex())
            who = client.encode("ascii")
            if who not in sessions:
                sessions[who] = [hybrid_farcaster4k.setup(a, None) for a in ("compact-deep", "compact-leaf")]
            deep, leaf = hist.exchange(row, who, state, *sessions[who], seq, epochs)
            for scope in ("all", group):
                c = stats[scope]
                c.update(queries=1, deep_B=deep, leaf_B=leaf, gross_saved_B=max(0, leaf-deep),
                         gross_extra_B=max(0, deep-leaf), wins=int(leaf>deep), losses=int(deep>leaf), ties=int(leaf==deep))
        for group, c in stats.items():
            assert c["deep_B"] == gold[group, "compact-deep"] and c["leaf_B"] == gold[group, "compact-leaf"]
        reused = [a for a in hist.assets if a["first_direct"]]
        links = Counter()
        examples = []
        for a in reused:
            i, j = a["seq"], a["first_direct"]
            grp, keys, pos = frames[j]
            links[grp] += 1
            if len(examples) < 3:
                examples.append(dict(selected_query=i, reused_query=j, node=a["node"], first_position=frames[i][2],
                    reused_position=pos, different_keys=keys != frames[i][1], later_group=grp))
        data = dict(scenario=name, selected_internal_nodes=len(hist.assets), direct_reuse_before_invalidation=len(reused),
                    direct_reuse_across_different_keys=sum(frames[a["seq"]][1] != frames[a["first_direct"]][1] for a in reused),
                    directly_reusing_queries=len({a["first_direct"] for a in reused}), first_reuse_by_stratum=links,
                    by_group=dict(stats), examples=examples)
        (OUT / f"reuse-{name}.json").write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    p.add_argument("scenario")
    args = p.parse_args()
    inspect(args.input, args.scenario)
