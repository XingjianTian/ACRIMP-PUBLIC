"""Replay two matched arms and attribute per-query changes to digest or framing bytes."""

import csv
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from screening.binding_workloads import cross_service_confirmation as bench  # noqa: E402
from screening.binding_workloads import adaptive_directory, fresh72_reuse, miller_six  # noqa: E402

PLAN = json.loads((HERE / "protocol.json").read_text())
NAME = PLAN["scenario"]
INPUT = HERE / "inputs.tsv.gz"


def write_json(name, data):
    (HERE / name).write_text(json.dumps(data, indent=2) + "\n")


def run(arm):
    args = SimpleNamespace(
        key_bytes=20, value_bytes=20, slot_offset=18, name=NAME, input=INPUT, arm=arm
    )
    return bench.run_arm(args)


def measure():
    runs, rows = [], []
    for arm in PLAN["arms"]:
        measurement = run(arm)
        runs.append(measurement)
        for group, values in measurement["groups"].items():
            request = values.get("request_B", 0)
            reply = values.get("reply_B", 0)
            rows.append(
                dict(
                    group=group,
                    arm=arm,
                    queries=values.get("queries", 0),
                    request_B=request,
                    reply_B=reply,
                    bytes=request + reply,
                    peak_B=values.get("peak_B", 0),
                )
            )
    for field in (
        "input_sha256",
        "queries",
        "writes",
        "clients",
        "initial_root",
        "final_root",
        "answer_sha256",
        "position_roots",
    ):
        assert runs[0][field] == runs[1][field], field
    assert runs[0]["clients"] == 1
    assert all(r["groups"]["all"]["peak_B"] <= PLAN["cache_bytes"] for r in runs)
    write_json(
        f"bench-{NAME}-runs.json",
        dict(key_bytes=20, value_bytes=20, slot_offset=18, runs=runs),
    )
    with (HERE / f"bench-{NAME}-summary.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def attribute():
    spec = importlib.util.spec_from_file_location(
        "cross_service_reuse", ROOT / "results/cross-service/trace_reuse.py"
    )
    tracker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tracker)
    tracker.OUT = HERE
    frames, deltas = {}, Counter()
    encode, exchange = adaptive_directory.Memo.encode, fresh72_reuse.History.exchange

    def counted(sender, raw, point=False, dry=False):
        result = encode(sender, raw, point=point, dry=dry)
        if not point:
            count = len(miller_six.parse_corrections(result, sender.scopes))
            frames["compact-" + sender.mode] = (len(result), 32 * count)
        return result

    def observed_exchange(history, *args):
        frames.clear()
        deep, leaf = exchange(history, *args)
        (deep_len, deep_payload), (leaf_len, leaf_payload) = (
            frames.get(m, (0, 0)) for m in PLAN["arms"]
        )
        assert leaf - deep == leaf_len - deep_len
        if deep == leaf:
            direction, sign = "equal", 1
            deltas["equal_queries_with_offsetting_components"] += (
                deep_payload != leaf_payload
            )
        else:
            direction, sign = ("saving", 1) if leaf > deep else ("extra", -1)
        deltas[f"{direction}_digest_B"] += sign * (leaf_payload - deep_payload)
        deltas[f"{direction}_metadata_B"] += sign * (
            leaf - deep - leaf_payload + deep_payload
        )
        return deep, leaf

    with (
        patch.object(adaptive_directory.Memo, "encode", counted),
        patch.object(fresh72_reuse.History, "exchange", observed_exchange),
    ):
        tracker.inspect(INPUT, NAME)
    ledger_path = HERE / f"reuse-{NAME}.json"
    ledger = json.loads(ledger_path.read_text())
    overall = ledger["by_group"]["all"]
    assert (
        sum(deltas[k] for k in ("saving_digest_B", "saving_metadata_B"))
        == overall["gross_saved_B"]
    )
    assert (
        sum(deltas[k] for k in ("extra_digest_B", "extra_metadata_B"))
        == overall["gross_extra_B"]
    )
    assert deltas["equal_digest_B"] + deltas["equal_metadata_B"] == 0
    ledger["byte_components_by_query_outcome"] = dict(deltas)
    stops = Counter()
    repair_node = adaptive_directory.Memo.repair_node

    def count_stop(memo, state, start):
        stop = repair_node(memo, state, start)
        if start >= 256:
            reason = "frontier_was_directory_leaf"
        elif stop >= 256:
            reason = "descended_to_directory_leaf"
        else:
            prefix = (
                "stopped_at_original_internal"
                if start == stop
                else "descended_to_internal"
            )
            valid = sum(
                memo.tree[n] == adaptive_directory.current(state, n)
                for n in (2 * stop, 2 * stop + 1)
            )
            assert valid in (0, 2)
            reason = f"{prefix}_{valid}_valid_children"
        stops[reason] += 1
        return stop

    with patch.object(adaptive_directory.Memo, "repair_node", count_stop):
        diagnostic = run("compact-deep")
    original = json.loads((HERE / f"bench-{NAME}-runs.json").read_text())["runs"][0]
    assert diagnostic["wire_sizes_sha256"] == original["wire_sizes_sha256"]
    assert (
        sum(n for k, n in stops.items() if k.startswith("descended_to_internal"))
        == ledger["selected_internal_nodes"]
    )
    ledger["missing_frontier_stop_reasons"] = dict(stops)
    write_json(ledger_path.name, ledger)


if __name__ == "__main__":
    measure()
    attribute()
