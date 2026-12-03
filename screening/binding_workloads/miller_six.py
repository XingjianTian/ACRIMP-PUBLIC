"""Six fixed two-read traces, production deep/leaf selectors and Miller directory ports."""
from itertools import product
from statistics import median
from unittest.mock import patch

from screening.daily_binding import auth, replay as r
from . import adaptive_directory as directory
from . import adaptive_fused, bench, policies
from .miller_projection import ProjectionMemo

OUT = r.ROOT / "results/miller-six"
ARMS = ("compact-deep", "compact-leaf", "compact-frontier", "miller-reuse", "miller-suspend", "miller-both", "miller-both-side")
CASES = tuple(product(("missing", "stale"), ("reuse", "left", "write")))
KEYS = tuple(bytes([i]) + (i + 1).to_bytes(19, "big") for i in range(8))
# The first eight leaves are heap positions 256..263.
N45, N67, N47 = 130, 131, 65
consume_fused = adaptive_fused.consume


def consume_checkpoint(rd, client, groups, cells, signed_root):
    # The original driver passes the authenticated root to consume immediately after checking the HMAC.
    if isinstance(client.memo, ProjectionMemo):
        client.memo.root_received = signed_root
    return consume_fused(rd, client, groups, cells, signed_root)


def parse_corrections(packet, scopes):
    nodes = directory.frontier(scopes)
    kind = packet[:1]
    if kind == b"M":
        return [n for i, n in enumerate(nodes) if packet[1 + i // 8] & 1 << (i % 8)]
    if kind == b"A":
        return [256 + packet[j] for j in range(1, len(packet), 33)]
    if kind == b"C":
        return [int.from_bytes(packet[j:j + 2], "big") for j in range(1, len(packet), 34)]
    raise ValueError("unexpected correction format")


def snapshot(memo):
    if isinstance(memo, ProjectionMemo):
        contents = " ".join(k.hex() for k in memo.cache)
        positions = " ".join(str(i) for i,v in enumerate(memo.tree) if v is not None)
        return f"{contents} | {positions}"
    return " ".join(str(i) for i, value in enumerate(memo.tree) if value is not None)


def sequence(arm, origin, outcome, capture, corrupt=False):
    t = r.NOW()
    initial = {k: i + 1 for i, k in enumerate(KEYS)}
    state = auth.State(initial)
    seeds = {N67: directory.current(state, N67)}
    if origin == "stale":
        seeds.update({n: directory.current(state, n) for n in (N45, N47)})
    # Both starts serve the exact same map. Only initial client knowledge changes.
    state.update([(KEYS[4], 24)])
    init_ns = r.NOW() - t
    t = r.NOW()
    client = policies.make_client("points", 65535)
    before = client.memo.cost()
    make_memo = ProjectionMemo if arm.startswith("miller") else directory.Memo
    client.memo, sender = make_memo(arm), make_memo(arm)
    client.size += client.memo.cost() - before
    sender.state = state
    for memo in (client.memo, sender):
        for n, h in seeds.items():
            memo.tree[n] = h
        if isinstance(memo, ProjectionMemo):
            memo.capture = capture
            if origin == "stale":
                memo.remember_projection(seeds[N47], (seeds[N45], seeds[N67]))
    setup_ns = r.NOW() - t
    if capture or corrupt:
        encode_original = sender.encode
        def observed(raw, point=False, dry=False):
            packet = encode_original(raw, point, dry)
            if not point:
                if corrupt == index + 1:
                    return packet[:-1] + bytes([packet[-1] ^ 1])
                sender.packet = packet
            return packet
        sender.encode = observed
    rows = []
    for index, shard in enumerate((0, 2 if outcome == "left" else 6)):
        update_ns = 0
        if outcome == "write" and index == 1:
            t = r.NOW()
            state.update([(KEYS[4], 42)])
            update_ns = r.NOW() - t
        key = KEYS[shard]
        row = r.Row(1 + index, 0, 0, "", "query", (key,), (), (initial[key],))
        if capture:
            old_cache = snapshot(client.memo)
        t = r.NOW()
        client.memo.begin(row.q)
        result = adaptive_fused.execute(row, client, sender, state, {})
        elapsed = r.NOW() - t
        assert client.cell(key)[1] == state.root and client.cell(key)[2] == initial[key]
        peak = client.size
        if isinstance(client.memo, ProjectionMemo):
            assert client.memo.cache == sender.cache
            if client.memo.side:
                assert client.memo.tree == sender.tree
            peak += client.memo.cache_bytes()
        else:
            assert client.memo.tree == sender.tree
        assert peak <= r.LIMIT
        record = dict(origin=origin, sequence=outcome, arm=arm, read=index + 1,
                      query=f"k{shard}", request_B=result["request_B"], reply_B=result["reply_B"],
                      bytes=result["request_B"] + result["reply_B"], query_ns=elapsed,
                      setup_ns=setup_ns if index == 0 else 0, build_ns=init_ns if index == 0 else 0,
                      update_ns=update_ns, peak_B=peak)
        if capture:
            sent = sender.carried if isinstance(sender, ProjectionMemo) else parse_corrections(sender.packet, sender.scopes)
            record.update(directory_B=len(sender.packet), directory_hex=sender.packet.hex(),
                          sent_nodes=" ".join(map(str, sent)), root=state.root.hex(), answer=initial[key],
                          old_cache=old_cache, new_cache=snapshot(client.memo))
        rows.append(record)
    return rows


def main():
    traces, samples, totals = [], [], []
    with patch.object(adaptive_fused, "consume", consume_checkpoint):
        for origin, outcome in CASES:
            for arm in ARMS:
                traces.extend(sequence(arm, origin, outcome, True))
                for read in (1, 2):
                    try:
                        sequence(arm, origin, outcome, False, corrupt=read)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("forged directory packet accepted")
        for rep in range(31):
            for index, (origin, outcome) in enumerate(CASES):
                for arm in r.round_robin(ARMS, index + rep):
                    for row in sequence(arm, origin, outcome, False):
                        samples.append(dict(rep=rep, **row))
    trace_by = {(x["origin"], x["sequence"], x["arm"], x["read"]): x for x in traces}
    for x in samples:
        ref = trace_by[(x["origin"], x["sequence"], x["arm"], x["read"])]
        assert (x["request_B"], x["reply_B"]) == (ref["request_B"], ref["reply_B"])
    for origin, outcome in CASES:
        for arm in ARMS:
            pair = [trace_by[origin, outcome, arm, i] for i in (1, 2)]
            times = [x for x in samples if (x["origin"],x["sequence"],x["arm"]) == (origin,outcome,arm)]
            trial_query = [sum(x["query_ns"] for x in times if x["rep"] == rep) for rep in range(31)]
            trial_total = [sum(sum(x[k] for k in ("build_ns","setup_ns","update_ns","query_ns"))
                               for x in times if x["rep"] == rep) for rep in range(31)]
            totals.append(dict(origin=origin, sequence=outcome, arm=arm, first_B=pair[0]["bytes"],
                               second_B=pair[1]["bytes"], total_B=sum(x["bytes"] for x in pair),
                               query_median_us=median(trial_query)/1000,
                               total_median_us=median(trial_total)/1000, peak_B=max(x["peak_B"] for x in pair)))
    bench.write_csv(OUT / "reads.csv", traces)
    bench.write_csv(OUT / "timing.csv", samples)
    bench.write_csv(OUT / "summary.csv", totals)
    print(f"{len(traces)} verified reads, {len(samples)} timed reads, {len(traces)} rejected corruptions")


if __name__ == "__main__":
    main()
