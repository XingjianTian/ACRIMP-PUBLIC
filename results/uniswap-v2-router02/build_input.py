"""Rebuild the ordered replay and validate registry coverage from collect.py outputs."""

from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path
from struct import pack

from eth_hash.auto import keccak

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "protocol.json").read_text())
LO, END = PLAN["blocks_half_open"]
INIT_HASH = bytes.fromhex(
    "96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f"
)


def compressed(name):
    return json.loads(gzip.decompress((HERE / name).read_bytes()))


def main():
    events = compressed("factory-events.json.gz")
    evidence = compressed("window-calls.json.gz")
    boundary = json.loads((HERE / "boundary-checks.json").read_text())
    first, last = (evidence["bounds"][str(n)] for n in (LO, END - 1))
    assert first["parentHash"] == boundary[str(LO - 1)]["hash"]
    assert last["hash"] == boundary[str(END - 1)]["hash"]
    initial_count = boundary[str(LO - 1)]["pair_count"]
    assert initial_count == sum(e[0] < LO for e in events)
    assert len(events) == boundary[str(END - 1)]["pair_count"]
    assert all((e[6] == i + 1) for i, e in enumerate(events))

    registry, prefixes, event_order = {}, {}, defaultdict(list)

    def canonical(token0, token1):
        raw = bytes.fromhex("".join(sorted((token0, token1))))
        full = keccak(raw)
        slot = full[:20].hex()
        assert prefixes.setdefault(slot, raw) == raw, "key prefix collision"
        return slot, full

    for n, tx, log_id, token0, token1, pool, index, tx_hash in events:
        key, salt = canonical(token0, token1)
        expected = keccak(
            b"\xff" + bytes.fromhex(PLAN["factory"][2:]) + salt + INIT_HASH
        )[12:].hex()
        assert expected == pool and token0 < token1
        if n < LO:
            assert key not in registry
            registry[key] = pool
        else:
            event_order[n, tx].append((tx_hash, key, pool, log_id))
    assert len(registry) == initial_count
    lines = [f"I\t{k}\t{int(v, 16)}\n" for k, v in sorted(registry.items())]

    calls_by_tx = defaultdict(list)
    counts, strata = Counter(), Counter()
    targets = set()
    traced_writes, recorded_logs = 0, 0
    prev = None
    for n, tx, path, kind, a, b, good, value, tx_hash, direct_error in evidence[
        "calls"
    ]:
        assert LO <= n < END
        canonical(a, b)
        counts[f"{kind}_observed"] += 1
        counts[f"{kind}_all_same_tokens"] += a == b
        counts[f"{kind}_all_zero_token"] += min(int(a, 16), int(b, 16)) == 0
        if not good:
            counts[f"{kind}_uncommitted"] += 1
            counts[f"{kind}_uncommitted_own_error"] += direct_error
            state = (
                "no_address_return"
                if value is None
                else ("nonzero" if int(value, 16) else "zero")
            )
            counts[f"{kind}_uncommitted_{state}"] += 1
        else:
            calls_by_tx[n, tx].append((tuple(path), kind, a, b, value, tx_hash))
    for loc in sorted(set(calls_by_tx) | set(event_order)):
        matches = sorted(calls_by_tx[loc])
        paths = [c[0] for c in matches]
        assert len(set(paths)) == len(paths)
        assert all(b[: len(a)] != a for a, b in zip(paths, paths[1:])), (
            "overlapping relevant call frames"
        )
        actual_events = []
        new_pairs_in_tx = {event[1] for event in event_order[loc]}
        for ordinal, (path, kind, a, b, value, tx_hash) in enumerate(matches):
            key, _ = canonical(a, b)
            if kind == "W":
                assert key not in registry and int(value, 16)
                registry[key] = value
                actual_events.append((tx_hash, key, value))
                traced_writes += 1
                lines.append(f"W\t{key}={int(value, 16)}\n")
            else:
                assert value == registry.get(key, "0" * 40), (loc, path, key, value)
                counts["Q_present" if int(value, 16) else "Q_absent"] += 1
                counts["Q_same_tokens"] += a == b
                counts["Q_zero_token"] += min(int(a, 16), int(b, 16)) == 0
                if key in {k for _, k, _ in actual_events}:
                    counts["Q_after_creation_same_tx_same_pair"] += 1
                elif key in new_pairs_in_tx:
                    counts["Q_before_creation_same_tx_same_pair"] += 1
                targets.add(key)
                stratum = (
                    "first" if prev is None else "repeat" if prev == key else "switch"
                )
                prev = key
                strata[stratum] += 1
                pos = pack(">III", *loc, ordinal).hex()
                lines.append(
                    f"Q\t{pos}\t{PLAN['router']}\t{stratum}\t{key}={int(value, 16)}\n"
                )
        emitted = sorted(event_order[loc], key=lambda x: x[-1])
        assert actual_events == [e[:3] for e in emitted], loc
        recorded_logs += len(emitted)
    assert (
        len(registry) == len(events)
        and traced_writes == recorded_logs == len(events) - initial_count
    )
    raw = "".join(lines).encode()
    (HERE / "inputs.tsv.gz").write_bytes(gzip.compress(raw, mtime=0))
    summary = dict(
        first_header=first,
        last_header=last,
        event_coverage=[events[0][6], events[-1][6]],
        initial_pairs=initial_count,
        final_pairs=len(events),
        committed_create_calls=traced_writes,
        checked_distinct_pair_keys=len(prefixes),
        prefix_collisions=0,
        distinct_read_targets=len(targets),
        call_counts=counts,
        query_strata=strata,
        queries=sum(strata.values()),
        input_sha256=sha256(raw).hexdigest(),
        position_order="block, transactionIndex, 0-based ordinal among committed observed factory operations in the transaction (sorted by full traceAddress)",
        calls_source="https://portal.sqd.dev/datasets/ethereum-mainnet/stream",
        event_source="https://crypto-clickhouse.clickhouse.com/?user=crypto",
        factory_source="https://github.com/Uniswap/v2-core/blob/master/contracts/UniswapV2Factory.sol",
        router_source="https://github.com/Uniswap/v2-periphery/blob/master/contracts/UniswapV2Router02.sol",
    )
    (HERE / "input-audit.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
