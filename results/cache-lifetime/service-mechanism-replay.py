"""Replay the daily-reset Farcaster month and print the validator's byte attribution.

From the repository root: .venv/bin/python -B results/cache-lifetime/service-mechanism-replay.py
"""
import csv
import gzip
import json
from collections import Counter
from contextlib import ExitStack
from hashlib import file_digest
from pathlib import Path
from unittest.mock import patch

import reuse_age
from screening.binding_workloads import adaptive_fused, fresh72_reuse, miller_six, page4k_index

HERE = Path(__file__).resolve().parent
VALIDATOR = "00000000fc700472606ed4fa22623acf62c60553"
ARMS = ("deep", "leaf")
EXECUTE = adaptive_fused.execute


def observe_directory(sender, counts):
    encode = sender.encode

    def encode_and_count(raw, point=False, dry=False):
        packet = encode(raw, point, dry)
        if not point and not dry:
            digests = len(miller_six.parse_corrections(packet, sender.scopes))
            counts.update(directory_packets=1, directory_digests=digests,
                          directory_metadata_B=len(packet) - 32 * digests)
        return packet

    return patch.object(sender, "encode", encode_and_count)


class ServiceHistory(fresh72_reuse.History):
    def __init__(self, ledgers):
        super().__init__()
        self.ledgers = ledgers
        self.query_keys = {}
        self.matched_queries = 0
        self.groups = {
            name: {"queries": Counter(), "deep": Counter(), "leaf": Counter()}
            for name in ("switch", "other")
        }

    def exchange(self, row, who, state, deep, leaf, seq, epochs):
        recorded = {arm: next(self.ledgers[arm]) for arm in ARMS}
        category = recorded["deep"]["type"]
        for record in recorded.values():
            assert int(record["seq"]) == seq and int(record["block"]) == row.b
            assert record["caller"] == who.hex() and record["type"] == category
        service = who.hex() == VALIDATOR
        counts = {arm: Counter() for arm in ARMS}

        def measure(query, client, sender, index, history):
            arm = sender.mode
            if service:
                with observe_directory(sender, counts[arm]):
                    result = EXECUTE(query, client, sender, index, history)
            else:
                result = EXECUTE(query, client, sender, index, history)
            for field in ("request_B", "reply_B"):
                assert result[field] == int(recorded[arm][field])
                counts[arm][field] += result[field]
            return result

        with patch.object(adaptive_fused, "execute", measure):
            deep_B, leaf_B = super().exchange(row, who, state, deep, leaf, seq, epochs)
        self.matched_queries += 1
        if service:
            scope = "switch" if category == "switch" else "other"
            self.query_keys[seq] = (scope, row.q)
            group = self.groups[scope]
            for arm in ARMS:
                group[arm].update(counts[arm])
            saved = leaf_B - deep_B
            meta = counts["leaf"]["directory_metadata_B"] - counts["deep"]["directory_metadata_B"]
            digests = counts["leaf"]["directory_digests"] - counts["deep"]["directory_digests"]
            assert counts["leaf"]["request_B"] == counts["deep"]["request_B"]
            assert saved == 32 * digests + meta
            group["queries"].update(count=1, cheaper=int(saved > 0), dearer=int(saved < 0),
                                    equal=int(saved == 0), gross_saved_B=max(0, saved),
                                    gross_extra_B=max(0, -saved), net_saved_B=saved,
                                    metadata_gross_saved_B=max(0, meta), metadata_gross_extra_B=max(0, -meta))
        return deep_B, leaf_B

    def service_reuse(self):
        assets = [a for a in self.assets if a["caller"] == VALIDATOR]
        direct = [a for a in assets if a["first_direct"]]
        return {
            "selected_internal_nodes": len(assets),
            "first_direct_reuses": len(direct),
            "queries_with_first_direct_reuse": len({a["first_direct"] for a in direct}),
            "first_reuse_on_switch": sum(self.query_keys[a["first_direct"]][0] == "switch" for a in direct),
            "first_reuse_on_different_keys": sum(self.query_keys[a["seq"]][1] != self.query_keys[a["first_direct"]][1] for a in direct),
            "leaf_already_had_digest_at_first_reuse": sum(a["leaf_already_has"] for a in direct),
        }


def main():
    manifest = json.loads((HERE / "data-manifest.json").read_text())
    path = HERE.parents[1] / "work/cache-lifetime/inputs.tsv"
    with path.open("rb") as stream:
        assert file_digest(stream, "sha256").hexdigest() == manifest["input_sha256"]
    initial, events = reuse_age.fresh.load_trace(path)
    with ExitStack() as stack:
        ledgers = {}
        for arm in ARMS:
            archive = HERE / "outputs" / f"compact-{arm}-1d-queries.csv.gz"
            ledgers[arm] = csv.DictReader(stack.enter_context(gzip.open(archive, "rt")))
        tracker = ServiceHistory(ledgers)
        with page4k_index.codec(), patch.object(fresh72_reuse, "History", return_value=tracker):
            month = reuse_age.run(initial, events, 1)
        assert all(next(ledger, None) is None for ledger in ledgers.values())
    assert tracker.matched_queries == manifest["queries"]
    with (HERE / "reuse-age.csv").open() as stream:
        recorded = next(r for r in csv.DictReader(stream) if r["reset_days"] == "1")
        assert month == {k: int(v) for k, v in recorded.items()}
    print(json.dumps({
        "reset_days": 1,
        "caller": VALIDATOR,
        "input_sha256": manifest["input_sha256"],
        "queries_matched_on_request_and_reply_per_arm": tracker.matched_queries,
        "service_query_groups": tracker.groups,
        "service_node_events": tracker.service_reuse(),
        "all_callers_node_ledger": month,
    }, indent=2))


if __name__ == "__main__":
    main()
