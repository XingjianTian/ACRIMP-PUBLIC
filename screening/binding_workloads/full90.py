"""Continuous 90-day experiment. All state updates in order, one cold start per arm."""

import argparse
import gzip
import json
from collections import Counter
from functools import partial
from screening.daily_binding import auth, replay as r
from . import bench, schedules, policies, read_rich, omit, rival
from .partial import execute_partial

DATA = r.ROOT / "data/raw/farcaster-full"
OUT = r.ROOT / "results/binding-full"
FIRST = 112034650
MAIN_SEED = 20261106


def initial():
    with gzip.open(DATA / "initial.json.gz", "rt") as f:
        return {r.address(k): v for k, v in json.load(f).items()}


def updates():
    with gzip.open(DATA / "writes.jsonl.gz", "rt") as f:
        for line in f:
            x = json.loads(line)
            yield r.Row(
                x["b"],
                x["txi"],
                x["i"],
                x["tx"],
                "lookup",
                (),
                tuple((r.address(k), v) for k, v in x["writes"]),
                (),
            )


def rows(start, seed):
    sampler = schedules.AddressSampler(start.copy(), seed)
    for n, row in enumerate(updates(), 1):
        keys = sampler.draw("q32-s8-r75") if n % 8 == 0 else ()
        truth = tuple(start.get(k, 0) for k in keys)
        yield r.Row(row.b, row.txi, row.i, row.tx, "lookup", keys, row.writes, truth)
        for k, v in row.writes:
            if v:
                start[k] = v
            else:
                del start[k]


def configs(family):
    pts = ("points", 65535)
    if family == "old":
        return {name: (cfg, r.execute) for name, cfg in read_rich.GRID.items()}
    if family == "ticket":
        from . import page_session

        return {
            "version-ticket": (("incremental", 1), page_session.tagged),
            "compact-push": (("incremental", 1), page_session.push),
        }
    if family == "page":
        from . import page_session

        return {
            "compact-pull": (("incremental", 1), page_session.pull),
            "compact-push": (("incremental", 1), page_session.push),
            "omit-page": (("incremental", 1), partial(omit.execute, reuse=False)),
        }
    if family == "adapt":
        return {
            "omit-freq32": (("freq_threshold", 32), omit.execute),
            "omit-rent50": (("rent", 50), omit.execute),
            "omit-rent100": (("rent", 100), omit.execute),
            "omit-page": (("incremental", 1), partial(omit.execute, reuse=False)),
            "mirror-zlib": (pts, rival.execute_deflate),
        }
    if family == "address":
        return {
            "mirror-ref": (pts, rival.execute_ref),
            "omit-q8": (("q_threshold", 8), omit.execute),
        }
    return {
        "points": (pts, r.execute),
        "inc": (("incremental", 1), r.execute),
        "partial-q8": (("q_threshold", 8), execute_partial),
        "mirror": (pts, rival.execute_mirror),
        "omit-point": (pts, omit.execute),
        "omit-q8": (("q_threshold", 8), omit.execute),
        "omit-q2": (("q_threshold", 2), omit.execute),
        "omit-page": (("incremental", 1), partial(omit.execute, reuse=False)),
    }


def run(family, seed):
    start = initial()
    t = r.NOW()
    state = auth.State(start)
    init = r.NOW() - t
    clients = {}
    for name, (cfg, fn) in configs(family).items():
        t = r.NOW()
        c = read_rich.factory(*cfg)
        memo = r.NodeMemo(True)
        clients[name] = (c, memo, fn, r.NOW() - t)
    history = {}
    blocks = {}
    update_ns = 0
    peak_history = 0
    for n, row in enumerate(rows(start, seed), 1):
        period = (row.b - FIRST) // (30 * 43200) + 1
        assert 1 <= period <= 3
        counters = blocks.setdefault(period, {name: Counter() for name in clients})
        if row.q:
            for name in r.round_robin(list(clients), n // 8):
                client, memo, fn, _ = clients[name]
                data = fn(row, client, memo, state, history)
                peak = data.pop("peak_cache_B")
                data.pop("cache_B")
                acc = counters[name]
                acc.update(data)
                acc["calls"] += 1
                acc["peak_B"] = max(acc["peak_B"], peak)
                assert peak <= r.LIMIT
        t = r.NOW()
        for s in {k[0] for k, _ in row.writes}:
            old = state.shard_root(s)
            if any(cli.roots[s] == old for cli, *_ in clients.values()):
                history[s, old] = state.page(s)
        state.update(row.writes)
        if n % 1024 == 0:
            live = {
                (s, root)
                for cli, *_ in clients.values()
                for s, root in enumerate(cli.roots)
                if root is not None
            }
            history = {k: v for k, v in history.items() if k in live}
        update_ns = r.NOW() - t
        peak_history = max(peak_history, len(history))
        for acc in counters.values():
            acc["update_ns"] += update_ns
            acc["writes"] += 1
            acc["key_writes"] += len(row.writes)
        if n % 20000 == 0:
            print(family, seed, n, flush=True)
    assert n == 138419 and len(start) == 326989
    out = []
    for period, measures in sorted(blocks.items()):
        for name, acc in measures.items():
            d = dict(acc)
            setup = clients[name][3] if period == 1 else 0
            build = init if period == 1 else 0
            out.append(
                dict(
                    strategy=name,
                    period=period,
                    seed=seed,
                    bytes=d["request_B"] + d["reply_B"],
                    build_ns=build,
                    setup_ns=setup,
                    total_ns=build + setup + d["client_ns"] + d["server_ns"] + d["update_ns"],
                    peak_history_pages=peak_history,
                    **d,
                )
            )
    bench.write_csv(OUT / f"long-{family}-{seed}.csv", out)
    print(family, "DONE", len(out), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("family", choices=["old", "new", "address", "adapt", "page", "ticket"])
    p.add_argument("--seed", type=int, default=MAIN_SEED)
    a = p.parse_args()
    run(a.family, a.seed)
