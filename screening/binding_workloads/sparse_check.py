"""Targeted fresh-seed check of partial mixed-hit reuse under infrequent reads."""
from concurrent.futures import ProcessPoolExecutor
from statistics import median
from unittest.mock import patch

from screening.daily_binding import replay
from . import bench, partial, policies, read_rich

SEEDS = (50921, 63647, 77191)
CASE = "q32-s8-r75"
CADENCE = 8
BASE_EXECUTE = replay.execute
CONFIGS = {
    **read_rich.GRID,
    "partial_points": ("partial_points", policies.NEVER),
    "partial_q8": ("partial_q8", 8),
}


class PartialClient(policies.WorkloadClient):
    """The protocol variant is static; it adds no persistent client fields."""


def factory(family, param):
    if family in ("partial_points", "partial_q8"):
        return PartialClient("points" if family == "partial_points" else "q_threshold", param)
    return read_rich.factory(family, param)


def execute(row, client, memo, state, history):
    handler = partial.execute_partial if isinstance(client, PartialClient) else BASE_EXECUTE
    return handler(row, client, memo, state, history)


def run_seed(seed):
    source, original = replay.inputs()
    snapshot = bench.split_state(source, original)
    rows, _ = bench.schedule_inputs(source, original, CASE, seed, CADENCE, False)
    results = []
    with patch.object(policies, "make_client", factory), patch.object(replay, "execute", execute):
        for rep in range(5):
            runs, _, _ = bench.one(snapshot, rows, CONFIGS, rep)
            for r in runs:
                assert r["versions"] == len(rows) and r["peak_cache_B"] <= replay.LIMIT
                assert r["bytes"] == r["request_B"] + r["reply_B"]
                r.update(seed=seed, workload=CASE, cadence=CADENCE)
                r["query_ns"] = r["client_ns"] + r["server_ns"] - r["setup_ns"]
                results.append(r)
    return results


def main():
    with ProcessPoolExecutor(3) as pool:
        records = [r for group in pool.map(run_seed, SEEDS) for r in group]
    bench.write_csv(bench.OUT / "sparse-repeats.csv", records)
    summary = []
    for name in CONFIGS:
        rows = [r for r in records if r["strategy"] == name]
        for seed in SEEDS:
            per_seed = [r for r in rows if r["seed"] == seed]
            assert len(per_seed) == 5 and len({r["bytes"] for r in per_seed}) == 1
        for label in (*SEEDS, "pooled"):
            subset = [r for r in rows if label == "pooled" or r["seed"] == label]
            fields = ["bytes", "request_B", "reply_B", "calls", "keys", "versions",
                      "writes", "partial_offers", "reused_keys", "root_mismatches",
                      "query_ns", "total_ns", "client_ns", "server_ns", "update_ns",
                      "index_init_ns", "setup_ns"]
            summary.append(dict(seed=label, strategy=name,
                peak_B=max(r["peak_cache_B"] for r in subset),
                **{f: median([sum(r.get(f,0) for r in subset if r["rep"] == i)
                              for i in range(5)]) for f in fields}))
    bench.write_csv(bench.OUT / "sparse-summary.csv", summary)
    for row in sorted((r for r in summary if r["seed"] == "pooled"),
                      key=lambda r:(r["bytes"], r["total_ns"])):
        print(row["strategy"], row["bytes"], row["total_ns"], flush=True)


if __name__ == "__main__":
    main()
