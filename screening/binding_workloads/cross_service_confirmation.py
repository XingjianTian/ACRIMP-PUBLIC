"""Replay an ordered I/Q/W trace through five frozen directory protocols.

I  keyhex  value
W  keyhex=value[,keyhex=value...]
Q  positionhex  client  first|repeat|switch|other  keyhex=value[,keyhex=value...]
Records use tabs. A zero value denotes absence/deletion. A trace's producer
defines its switch label. All requests preceding each switch warm the cache.
"""

import argparse
import gzip
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path
from statistics import median
from struct import Struct
from unittest.mock import patch

from screening.daily_binding import auth, replay as r
from . import hybrid_farcaster4k, page4k_index as ix, pickle_port
from .caller_confirmation import write_csv

ARMS = ("compact-deep", "compact-leaf", "pickle-demand", "compact-depth1", "compact-depth2")
STRATA = ("first", "repeat", "switch", "other")
WIRE_COUNTS = Struct(">QQ")
OUT = r.ROOT / "results/cross-service"


def read_trace(path):
    initial, events, previous = {}, [], b""
    operation = ""
    open_text = gzip.open if path.suffix == ".gz" else open
    with open_text(path, "rt", encoding="ascii") as source:
        for line_n, line in enumerate(source, 1):
            try:
                operation, *fields = line.rstrip("\r\n").split("\t")
                if operation == "I":
                    key, value = bytes.fromhex(fields[0]), int(fields[1])
                    if len(fields) != 2 or events or key in initial:
                        raise ValueError("unexpected initial record")
                    auth._valid_record(key, value)
                    initial[key] = value
                    continue
                pairs = tuple((bytes.fromhex(k), int(v)) for k, v in
                              (pair.split("=") for pair in fields[-1].split(",")))
                for key, value in pairs:
                    auth._valid_record(key, value, allow_delete=True)
                if operation == "W" and len(fields) == 1:
                    events.append((None, None, None, pairs))
                elif operation == "Q" and len(fields) == 4:
                    pos, who, group, _ = fields
                    pos = bytes.fromhex(pos)
                    if pos <= previous or not who or group not in STRATA:
                        raise ValueError("invalid query position, client or stratum")
                    previous = pos
                    keys, values = zip(*pairs, strict=True)
                    if len(set(keys)) != len(keys):
                        raise ValueError("duplicate query key")
                    row = r.Row(*r.POS.unpack(pos), "", "", keys, (), values)
                    events.append((row, who, group, ()))
                else:
                    raise ValueError("unexpected record type or field count")
            except (IndexError, ValueError) as error:
                raise ValueError(f"{path}:{line_n} {operation}: {error}") from error
    if not previous:
        raise ValueError("trace contains no queries")
    return initial, events


def run_arm(args):
    key_bytes, value_bytes = args.key_bytes, args.value_bytes
    offset = key_bytes - 2 if args.slot_offset is None else args.slot_offset
    if not (0 <= offset <= key_bytes - 2 and 1 <= value_bytes <= 255):
        raise ValueError("invalid key/value widths or slot offset")
    with ExitStack() as scope:
        scope.enter_context(ix.codec())
        for owner, name, value in (
            (auth, "KEY_BYTES", key_bytes), (auth, "VALUE_BYTES", value_bytes),
            (r, "DOMAIN", ("proofcache-cross-service-v1/" + args.name).encode("ascii")),
            (r, "key_slot", lambda k: int.from_bytes(k[offset:offset + 2], "big") & 1023),
        ):
            scope.enter_context(patch.object(owner, name, value))
        initial, events = read_trace(args.input)
        with args.input.open("rb") as source:
            input_hash = hashlib.file_digest(source, "sha256").hexdigest()
        return replay(args.arm, input_hash, initial, events)


def replay(arm, input_hash, initial, events):
    start = r.NOW()
    state = ix.Index(initial)
    build_ns = r.NOW() - start
    start = r.NOW()
    publisher = pickle_port.Publisher() if arm == "pickle-demand" else None
    publisher_setup_ns = r.NOW() - start if publisher is not None else 0
    first_root = state.root.hex()
    sessions = {}
    records = defaultdict(Counter)
    answers, roots, wire = (hashlib.sha256() for _ in range(3))
    update_ns = publisher_update_ns = writes = write_keys = setup_ns = 0
    for row, who, group, edits in events:
        if row is None:
            start = r.NOW()
            state.update(edits)
            update_ns += r.NOW() - start
            if publisher is not None:
                start = r.NOW()
                publisher.update(state, edits)
                publisher_update_ns += r.NOW() - start
            writes += 1
            write_keys += len(edits)
            continue
        if who not in sessions:
            start = r.NOW()
            sessions[who] = hybrid_farcaster4k.setup(arm, publisher)
            setup_ns += r.NOW() - start
        start = r.NOW()
        packet, peak = hybrid_farcaster4k.exchange(
            arm, sessions[who], who, row, state, None, publisher)
        query_ns = r.NOW() - start
        if peak > r.LIMIT:
            raise ValueError("client cache exceeds 1 MiB")
        pos = row.version()
        roots.update(pos + state.root)
        answers.update(pos + r.U16.pack(len(row.q)))
        for key, value in zip(row.q, row.truth, strict=True):
            answers.update(key + value.to_bytes(auth.VALUE_BYTES, "big"))
        wire.update(WIRE_COUNTS.pack(packet["request_B"], packet["reply_B"]))
        rec = records[group]
        rec["queries"] += 1
        rec["keys"] += len(row.q)
        rec["request_B"] += packet["request_B"]
        rec["reply_B"] += packet["reply_B"]
        rec["cpu_ns"] += query_ns
        rec["peak_B"] = max(rec["peak_B"], peak)
    total = sum(records.values(), Counter())
    total["peak_B"] = max(rec["peak_B"] for rec in records.values())
    total["cpu_ns"] += build_ns + setup_ns + update_ns + publisher_setup_ns + publisher_update_ns
    return dict(arm=arm, input_sha256=input_hash, queries=total["queries"], writes=writes,
                write_keys=write_keys, clients=len(sessions), initial_members=len(initial),
                initial_root=first_root, final_root=state.root.hex(), position_roots=roots.hexdigest(),
                answer_sha256=answers.hexdigest(), wire_sizes_sha256=wire.hexdigest(),
                largest_page_B=state.max_used, build_ns=build_ns, setup_ns=setup_ns, update_ns=update_ns,
                publisher_setup_ns=publisher_setup_ns, publisher_update_ns=publisher_update_ns,
                shared_issued_B=publisher.issued_B if publisher else 0,
                shared_patch_B=publisher.patch_B if publisher else 0,
                groups={"all": total, **{s: records[s] for s in STRATA}})


def summary(runs):
    for field in ("input_sha256", "queries", "writes", "write_keys", "clients", "initial_members",
                  "initial_root", "final_root", "position_roots", "answer_sha256", "largest_page_B"):
        assert len({run[field] for run in runs}) == 1, field
    grouped = {arm: sorted((run for run in runs if run["arm"] == arm), key=lambda run: run["rep"])
               for arm in ARMS}
    rows = []
    for arm, reps in grouped.items():
        assert [r["rep"] for r in reps] == [0, 1, 2]
        for field in ("wire_sizes_sha256", "shared_issued_B", "shared_patch_B"):
            assert len({run[field] for run in reps}) == 1, field
        for group in ("all", *STRATA):
            samples = [run["groups"][group] for run in reps]
            target = [run["groups"][group] for run in grouped[ARMS[0]]]
            q = samples[0]
            for field in ("queries", "keys", "request_B", "reply_B", "peak_B"):
                assert len({s.get(field, 0) for s in samples}) == 1, field
            assert q.get("queries", 0) == target[0].get("queries", 0)
            wire = q.get("request_B", 0) + q.get("reply_B", 0)
            saved = wire - target[0].get("request_B", 0) - target[0].get("reply_B", 0)
            cpu = [s.get("cpu_ns", 0) for s in samples]
            deltas = [a.get("cpu_ns", 0) - b for a, b in zip(target, cpu, strict=True)]
            ratios = [100 * delta / b for delta, b in zip(deltas, cpu, strict=True) if b]
            rows.append(dict(group=group, arm=arm, queries=q.get("queries", 0), keys=q.get("keys", 0),
                             request_B=q.get("request_B", 0), reply_B=q.get("reply_B", 0),
                             bytes=wire, peak_B=q.get("peak_B", 0), cpu_s=median(cpu) / 1e9,
                             cpu_min_s=min(cpu) / 1e9, cpu_max_s=max(cpu) / 1e9,
                             deep_saved_B=saved, deep_saved_pct=100 * saved / wire if wire else "",
                             paired_deep_extra_cpu_s=median(deltas) / 1e9,
                             paired_deep_extra_cpu_pct=median(ratios) if ratios else ""))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("name")
    parser.add_argument("--key-bytes", type=int, required=True)
    parser.add_argument("--value-bytes", type=int, required=True)
    parser.add_argument("--slot-offset", type=int)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--arm", choices=ARMS)
    args = parser.parse_args()
    if not args.name or any(not (c.isascii() and (c.isalnum() or c in "_-")) for c in args.name):
        raise ValueError("use a plain ASCII experiment name")
    if args.arm:
        print(json.dumps(run_arm(args)))
        return
    runs = []
    for rep in range(3):
        for arm in ARMS[rep:] + ARMS[:rep]:
            result = subprocess.check_output(
                [sys.executable, "-m", __spec__.name, *sys.argv[1:], "--arm", arm], text=True,
                env=dict(os.environ, PYTHONHASHSEED="0"))
            runs.append({"rep": rep, **json.loads(result)})
            print(args.name, rep, arm, flush=True)
    rows = summary(runs)
    args.out.mkdir(parents=True, exist_ok=True)
    prefix = f"bench-{args.name}"
    write_csv(args.out / (prefix + "-summary.csv"), rows)
    (args.out / (prefix + "-runs.json")).write_text(json.dumps({
        "scenario": args.name, "key_bytes": args.key_bytes, "value_bytes": args.value_bytes,
        "slot_offset": args.slot_offset if args.slot_offset is not None else args.key_bytes - 2,
        "cache_per_client_B": r.LIMIT, "page_B": ix.PAGE_BYTES,
        "cpu_scope": "process CPU; all includes index build, client setup, all updates, queries, and PICKLE publisher. Strata include exchange only, with full prior history. Input parsing and audit hashing excluded.",
        "wire_scope": "actual serialized client requests and server replies; shared PICKLE publisher maintenance separately logged",
        "runs": runs,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
