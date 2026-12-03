"""Collect normalized Ethereum mainnet evidence. Requires eth-abi and eth-hash[pycryptodome]."""

import argparse
import gzip
import importlib.util
import json
import subprocess
import tempfile
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAN = json.loads((HERE / "protocol.json").read_text())
LO, END = PLAN["blocks_half_open"]
FACTORY, ROUTER = PLAN["factory"], PLAN["router"]
GET, CREATE, LENGTH = "0xe6a43905", "0xc9c65396", "0x574f2ba3"
TOPIC = "0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9"
spec = importlib.util.spec_from_file_location(
    "poh_source", ROOT / "data/raw/cross-service-identity/acquire.py"
)
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


def save(name, value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    (HERE / name).write_bytes(gzip.compress(raw, mtime=0))


def address(word):
    assert len(word) == 64 and int(word[:24], 16) == 0
    return word[24:].lower()


def scan(lo, hi, query, page_size, offline=False):
    """SQD returns sparse blocks plus the terminal header. Resume at last height + 1."""
    while lo <= hi:
        scales = (1, 2, 4, 8, 3, 6, 12, 16, 9, 15, 25, 32, 50, 75)
        choices = []
        for order, scale in enumerate(scales):
            end = min(hi, lo + max(1, page_size // scale) - 1)
            url = (
                source.SQD
                if order % 3 != 2
                else source.SQD.replace("/stream", "/finalized-stream")
            )
            request = dict(type="evm", fromBlock=lo, toBlock=end, **query)
            key = sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
            cache = Path(tempfile.gettempdir()) / f"acrimp-uniswap-sqd-{key}.gz"
            if cache.exists() or not offline:
                choices.append((not cache.exists(), order, request, cache, url))
        if not choices:
            raise RuntimeError(f"Missing local SQD page at {lo}")
        for attempt, (_, _, request, cache, url) in enumerate(sorted(choices)):
            end = request["toBlock"]
            try:
                raw = (
                    gzip.decompress(cache.read_bytes())
                    if cache.exists()
                    else source.post(url, request)
                )
                blocks = [json.loads(line) for line in raw.splitlines()]
                heights = [b["header"]["number"] for b in blocks]
                assert (
                    heights
                    and heights == sorted(set(heights))
                    and lo <= heights[0] <= heights[-1] <= end
                )
                if not cache.exists():
                    cache.write_bytes(gzip.compress(raw, mtime=0))
                break
            except (
                RuntimeError,
                KeyError,
                IndexError,
                ValueError,
                AssertionError,
            ) as exc:
                if attempt == len(choices) - 1:
                    raise
                print("retry", lo, end, str(exc)[:120], flush=True)
        yield from blocks
        lo = heights[-1] + 1


def history():
    entries = []
    ranges = [(lo, min(lo + 100000, END)) for lo in range(10000000, END, 100000)]
    while ranges:
        lo, hi = ranges.pop(0)
        query = (
            f"SELECT block_number,transaction_index,log_index,transaction_hash,topics,data FROM ethereum.logs "
            f"PREWHERE block_number>={lo} AND block_number<{hi} AND address='{FACTORY}' "
            f"WHERE splitByChar(',',topics)[1]='{TOPIC}' ORDER BY block_number,log_index FORMAT JSONEachRow"
        )
        cache = Path(tempfile.gettempdir()) / f"acrimp-uniswap-ch-{lo}-{hi}.gz"
        if cache.exists():
            raw = gzip.decompress(cache.read_bytes())
        else:
            result = subprocess.run(
                [
                    "curl",
                    "-fsSL",
                    "--compressed",
                    "--max-time",
                    "55",
                    "-H",
                    "Content-Type: application/json",
                    "--data-binary",
                    "@-",
                    "https://crypto-clickhouse.clickhouse.com/?user=crypto",
                ],
                input=query.encode(),
                capture_output=True,
            )
            if result.returncode:
                if hi - lo < 1000:
                    raise RuntimeError((lo, hi, result.stderr[:300]))
                mid = (lo + hi) // 2
                ranges[:0] = [(lo, mid), (mid, hi)]
                continue
            raw = result.stdout
            cache.write_bytes(gzip.compress(raw, mtime=0))
        rows = raw.splitlines()
        for row in rows:
            event = json.loads(row)
            height = int(event["block_number"])
            topic, t0, t1 = event["topics"].split(",")
            data = event["data"][2:]
            assert topic == TOPIC and lo <= height < hi and len(data) == 128
            token0, token1, pair = address(t0[2:]), address(t1[2:]), address(data[:64])
            index = int(data[64:], 16)
            assert (
                token0 < token1
                and int(token0, 16)
                and int(pair, 16)
                and index == len(entries) + 1
            )
            entries.append(
                [
                    height,
                    int(event["transaction_index"]),
                    int(event["log_index"]),
                    token0,
                    token1,
                    pair,
                    index,
                    event["transaction_hash"] if height >= LO else None,
                ]
            )
        print("events through", hi - 1, len(entries), flush=True)
    assert entries[0][0] < LO
    save("factory-events.json.gz", entries)
    print("events", len(entries), flush=True)


def calls(offline=False):
    fields = {
        "block": dict.fromkeys(["number", "hash", "parentHash", "timestamp"], True),
        "trace": source.fields,
        "transaction": dict.fromkeys(["transactionIndex", "hash", "status"], True),
    }
    query = {
        "fields": fields,
        "traces": [
            {
                "callFrom": [ROUTER],
                "callTo": [FACTORY],
                "callSighash": [GET],
                "parents": True,
                "transaction": True,
            },
            {
                "callTo": [FACTORY],
                "callSighash": [CREATE],
                "parents": True,
                "transaction": True,
            },
        ],
    }
    records, bounds = [], {}
    previous_block = LO - 1
    for block in scan(LO, END - 1, query, 900, offline=offline):
        height = block["header"]["number"]
        assert height > previous_block
        previous_block = height
        if height in (LO, END - 1):
            bounds[height] = block["header"]
        txs = {t["transactionIndex"]: t["hash"] for t in block.get("transactions", [])}
        for trace in block.get("traces", []):
            a = trace.get("action", {})
            data = a.get("input", "")
            selector = data[:10]
            if a.get("to") != FACTORY or selector not in (GET, CREATE):
                continue
            if selector == GET and a.get("from") != ROUTER:
                continue
            assert a["type"] in ("call", "staticcall")
            assert len(data) >= 138
            tx = trace["transactionIndex"]
            good = source.viable(trace, block)
            output = trace.get("result", {}).get("output")
            abi_address = bool(
                output and len(output) == 66 and output[2:26] == "0" * 24
            )
            assert abi_address or not good
            pair = address(output[2:]) if abi_address else None
            records.append(
                [
                    height,
                    tx,
                    trace["traceAddress"],
                    "Q" if selector == GET else "W",
                    address(data[10:74]),
                    address(data[74:138]),
                    good,
                    pair,
                    txs[tx],
                    bool(trace.get("error")),
                ]
            )
    assert previous_block == END - 1 and set(bounds) == {LO, END - 1}
    save("window-calls.json.gz", {"bounds": bounds, "calls": records})
    print("calls", len(records), flush=True)


def boundaries():
    endpoints = [
        "https://ethereum.publicnode.com",
        "https://eth.drpc.org",
        "https://eth.blockscout.com/api/eth-rpc",
        "https://1rpc.io/eth",
    ]
    checks = {}
    for n in (LO - 1, END - 1):
        for url in endpoints:
            try:

                def rpc(method, args):
                    request = {
                        "jsonrpc": "2.0",
                        "method": method,
                        "params": args,
                        "id": 1,
                    }
                    return json.loads(source.post(url, request))["result"]

                count = int(
                    rpc("eth_call", [{"to": FACTORY, "data": LENGTH}, hex(n)]), 16
                )
                block = rpc("eth_getBlockByNumber", [hex(n), False])
                assert int(block["number"], 16) == n
                evidence = {"url": url, "pair_count": count, "hash": block["hash"]}
                if n == LO-1:
                    assert rpc("eth_getCode", [ROUTER, hex(10000000)]) == "0x"
                    configured = rpc("eth_call", [{"to": ROUTER, "data": "0xc45a0155"}, hex(n)])
                    assert "0x" + address(configured[2:]) == FACTORY
                    evidence["router_code_at_block_10000000"] = "0x"
                    evidence["factory_reported_by_router_at_boundary"] = FACTORY
                checks[n] = evidence
                break
            except (ValueError, TypeError, RuntimeError, KeyError) as err:
                print("archive", n, url, type(err).__name__, flush=True)
        if n not in checks:
            raise RuntimeError(f"No archival count for {n}")
    (HERE / "boundary-checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    print(checks, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument(
        "part", choices=["all", "history", "calls", "cached-calls", "boundaries"]
    )
    part = p.parse_args().part
    if part == "all":
        with ThreadPoolExecutor(3) as pool:
            jobs = {
                action.__name__: pool.submit(action)
                for action in (history, calls, boundaries)
            }
            issues = {}
            for name, job in jobs.items():
                try:
                    job.result()
                except Exception as error:
                    issues[name] = repr(error)
            if issues:
                raise RuntimeError(issues)
    elif part == "cached-calls":
        calls(offline=True)
    else:
        globals()[part]()
