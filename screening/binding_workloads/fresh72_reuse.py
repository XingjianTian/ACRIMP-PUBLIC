"""Instrument frozen deep/leaf replays separately from all performance measurements."""
import copy
import csv
import gzip
import json
from collections import Counter, defaultdict
from . import adaptive_directory as directory, adaptive_fused, fresh72_replay as fresh
from . import miller_six, page4k_index, paper_pickle_bench


def missing_digest_wire(sender, nodes):
    """Single-query intervention; keep every other digest and the actual state fixed."""
    shadow = copy.copy(sender)
    shadow.tree = sender.tree.copy()
    for node in nodes:
        shadow.tree[node] = None
    return len(directory.Memo.encode(shadow, b""))


class History:
    def __init__(self):
        self.assets = []
        self.pending = defaultdict(dict)
        self.counter = Counter()

    def exchange(self, row, who, state, deep, leaf, seq, epochs):
        client, sender = deep
        leaf_sender = leaf[1]
        standard = sender.encode

        def observed(raw, point=False, dry=False):
            if point:
                return standard(raw, point, dry)
            frontier = directory.frontier(sender.scopes)
            dirty = [n for n in frontier if sender.tree[n] != directory.current(state, n)]
            selected = [(n, sender.repair_node(state, n)) for n in dirty]
            pending = self.pending[who]
            direct = []
            for n in frontier:
                asset = pending.get(n)
                if (asset and not asset["first_direct"] and epochs[n] == asset["epoch"]
                        and sender.tree[n] == directory.current(state, n)):
                    direct.append(n)
                    asset["first_direct"] = seq
                    asset["leaf_already_has"] = int(leaf_sender.tree[n] == sender.tree[n])
            shadow_len = missing_digest_wire(sender, direct) if direct else 0
            packet = standard(raw, point, dry)
            if direct:
                for n in direct:
                    pending[n]["group_size"] = len(direct)
                    pending[n]["group_shadow_B"] = shadow_len - len(packet)
                self.counter["first_use_queries"] += 1
                self.counter["first_use_shadow_net_B"] += shadow_len - len(packet)
            sent = set(miller_six.parse_corrections(packet, sender.scopes))
            for n, stop in selected:
                if n != stop and stop < 256:
                    assert stop in sent
                    asset = dict(seq=seq, pos=row.version().hex(), caller=who.hex(), frontier=n,
                                 node=stop, epoch=epochs[stop], first_direct=0, leaf_already_has=0, group_size=0, group_shadow_B=0)
                    self.assets.append(asset)
                    pending[stop] = asset
            # A later recomputation must not revive the identity of a discarded investment.
            for n, asset in tuple(pending.items()):
                if (asset["first_direct"] or epochs[n] != asset["epoch"]
                        or sender.tree[n] != directory.current(state, n)):
                    del pending[n]
            return packet

        sender.encode = observed
        try:
            totals = []
            for cl, se in (deep, leaf):
                state.sender, se.state = se, state
                cl.memo.begin(row.q)
                result = adaptive_fused.execute(row, cl, se, state, {})
                totals.append(result["request_B"] + result["reply_B"])
        finally:
            del sender.encode
        return totals


def main():
    initial, events = fresh.load_trace(fresh.INPUT)
    state = page4k_index.Index(initial)
    sessions = {}
    epochs = [0] * 512
    history = History()
    counts = history.counter
    with page4k_index.codec(), gzip.open(fresh.OUT / "reuse-queries.csv.gz", "wt") as out:
        writer = csv.writer(out)
        writer.writerow(["seq", "position", "deep_B", "leaf_B", "leaf_minus_deep_B"])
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
            counts["queries"] += 1
            seq = counts["queries"]
            if who not in sessions:
                sessions[who] = tuple(paper_pickle_bench.clients(mode, None)
                                      for mode in ("compact-deep", "compact-leaf"))
            deep, leaf = history.exchange(row, who, state, *sessions[who], seq, epochs)
            difference = leaf - deep
            counts["deep_B"] += deep
            counts["leaf_B"] += leaf
            counts["saved_B"] += max(0, difference)
            counts["extra_B"] += max(0, -difference)
            counts["wins" if difference > 0 else "losses" if difference < 0 else "ties"] += 1
            writer.writerow([seq, row.version().hex(), deep, leaf, difference])
    assets = history.assets
    with gzip.open(fresh.OUT / "reuse-nodes.csv.gz", "wt") as out:
        writer = csv.DictWriter(out, fieldnames=["seq","pos","caller","frontier","node","epoch",
                                                "first_direct","leaf_already_has","group_size","group_shadow_B","same_epoch_at_end"])
        writer.writeheader()
        for a in assets:
            writer.writerow(dict(**a, same_epoch_at_end=int(epochs[a["node"]] == a["epoch"])))
    counts.update(dict(selections=len(assets), selecting_queries=len({a["seq"] for a in assets}),
                       direct=sum(bool(a["first_direct"]) for a in assets),
                       direct_leaf_already_has=sum(a["leaf_already_has"] for a in assets),
                       no_direct_same_epoch_at_end=sum(not a["first_direct"] and
                                                       epochs[a["node"]] == a["epoch"] for a in assets)))
    assert counts["leaf_B"] - counts["deep_B"] == counts["saved_B"] - counts["extra_B"]
    (fresh.OUT / "reuse.json").write_text(json.dumps(counts, indent=2) + "\n")


if __name__ == "__main__":
    main()
