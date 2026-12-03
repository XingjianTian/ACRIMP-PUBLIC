"""Cross-check the frozen Router02 SQD calls against public Ethereum ClickHouse data.

Uses only the standard library. With --fetch, curl fills missing cache shards.
The default reads all 30 existing shards offline.
"""
import argparse
import gzip
import json
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile

URL = "https://crypto-clickhouse.clickhouse.com/?user=crypto"
START, END, STEP = 11_000_000, 11_010_000, 1_000
FACTORY = "0x5c69bee701ef814a2b6a3edd4b1652cb9cc5aa6f"
ROUTER = "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"
GET, CREATE = "0xe6a43905", "0xc9c65396"


def query(kind, lo, hi):
    window = f"block_number >= {lo} AND block_number < {hi}"
    traces = f"FROM ethereum.traces FINAL PREWHERE {window}"
    target = f"""to_address = '{FACTORY}' AND (
        (from_address = '{ROUTER}' AND startsWith(input,'{GET}'))
        OR startsWith(input,'{CREATE}'))"""
    if kind == "target":
        columns = "transaction_hash,transaction_index,trace_address,call_type,input,output,status,error,block_hash"
        source = f"{traces} WHERE {target}"
    elif kind == "anc":
        # ClickHouse represents the root by an empty string, other paths by comma-separated child indices.
        path = "if(empty(trace_address),CAST([] AS Array(String)),splitByChar(',',trace_address))"
        prefixes = f"""arrayJoin(arrayMap(i -> arrayStringConcat(arraySlice({path},1,i),','),
            range(length({path})+1)))"""
        columns = "transaction_hash,trace_address,status,error"
        source = f"""{traces} WHERE (transaction_hash, trace_address) IN
            (SELECT transaction_hash,{prefixes} {traces} WHERE {target})"""
    else:
        columns = "hash,transaction_index,receipt_status,block_hash"
        source = f"""FROM ethereum.transactions FINAL PREWHERE {window}
            WHERE assumeNotNull(hash) IN (SELECT transaction_hash {traces} WHERE {target})"""
    # Group per block to stay below the public server's 2,000-result-row cap.
    return f"""SELECT block_number, groupArray(tuple({columns})) AS rows {source}
        GROUP BY block_number ORDER BY block_number FORMAT JSONEachRow"""


def verify(condition, message):
    if not condition:
        raise ValueError(message)


def decode(raw, lo, hi):
    rows = [json.loads(line) for line in raw.splitlines()]
    verify(rows and all("rows" in row and lo <= int(row["block_number"]) < hi for row in rows),
           f"Unexpected ClickHouse response for [{lo}, {hi}): {raw[-300:]!r}")
    return rows


def atomic_write(path, data):
    with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(data)
        pending = Path(temp.name)
    pending.replace(path)


def read_parts(kind, cache, fetch):
    for lo in range(START, END, STEP):
        hi = lo + STEP
        file = cache / f"{kind}-{lo}-{hi}.json.gz"
        if file.exists():
            rows = decode(gzip.decompress(file.read_bytes()), lo, hi)
        else:
            if not fetch:
                raise FileNotFoundError(f"{file} is missing. Use --fetch to retrieve it.")
            raw = subprocess.run(
                ["curl", "--fail", "--silent", "--show-error", "--location", "--compressed",
                 "--retry", "2", "--max-time", "90", "--data-binary", "@-", URL],
                input=query(kind, lo, hi).encode(), capture_output=True, check=True,
            ).stdout
            rows = decode(raw, lo, hi)
            atomic_write(file, gzip.compress(raw, mtime=0))
        for row in rows:
            for item in row["rows"]:
                yield int(row["block_number"]), item


def trace_path(text):
    return tuple(map(int, text.split(","))) if text else ()


def compare(sqd_file, cache, fetch):
    with gzip.open(sqd_file, "rt") as file:
        calls = json.load(file)["calls"]
    sqd = {(block, idx, tuple(path), tx): (kind, a, b, committed, result)
           for block, idx, path, kind, a, b, committed, result, tx, *_ in calls}
    verify(len(sqd) == len(calls), "Duplicate SQD trace identity")
    verify(all(START <= key[0] < END for key in sqd), "Unexpected SQD block range")
    ancestors = {(block, tx, trace_path(path)): (int(status), error)
                 for block, (tx, path, status, error) in read_parts("anc", cache, fetch)}
    receipts = {tx: (block, int(idx), block_hash, int(status))
                for block, (tx, idx, status, block_hash) in read_parts("receipt", cache, fetch)}
    seen = set()
    counts = Counter()
    first_half = Counter()
    for block, (tx, idx, path, _, data, output, status, error, block_hash) in read_parts("target", cache, fetch):
        path = trace_path(path)
        idx = int(idx)
        key = (block, idx, path, tx)
        verify(key not in seen, f"Duplicate ClickHouse trace {key}")
        seen.add(key)
        if key not in sqd:
            continue
        kind, a, b, committed, result = sqd[key]
        selector = GET if kind == "Q" else CREATE
        verify(data == selector + a.rjust(64, "0") + b.rjust(64, "0"), f"ABI input mismatch at {key}")
        receipt_block, receipt_idx, receipt_hash, receipt_status = receipts[tx]
        verify((block, idx, block_hash) == (receipt_block, receipt_idx, receipt_hash), f"Receipt mismatch at {key}")
        verify(ancestors[block, tx, path] == (int(status), error), f"Target frame mismatch at {key}")
        if block < (START + END) // 2:
            first_half[kind] += 1
        chain = [ancestors.get((block, tx, path[:i])) for i in range(len(path) + 1)]
        # One failing ancestor proves a rollback even when other frames are absent.
        failed = not receipt_status or any(frame and (not frame[0] or frame[1]) for frame in chain)
        if not failed and None in chain:
            counts["unresolved"] += 1
            continue
        verify(committed == (not failed), f"Commit status mismatch at {key}")
        counts["decidable"] += 1
        if committed:
            verify(output == "0x" + result.rjust(64, "0"), f"Returned address mismatch at {key}")
            counts["confirmed_return"] += 1
    return {"matched_on_both": len(seen & sqd.keys()), "SQD_only": len(sqd.keys() - seen),
            "CH_only": len(seen - sqd.keys()), "decidable_statuses": counts["decidable"],
            "agreed_cases_with_checked_return": counts["confirmed_return"],
            "status_unresolved": counts["unresolved"], "full_0_5k": dict(first_half),
            "data_source": URL, "bounds": [START, END]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqd", required=True, type=Path, help="SQD window-calls.json.gz")
    parser.add_argument("--cache", required=True, type=Path, help="Directory for 30 ClickHouse .json.gz shards")
    parser.add_argument("--output", required=True, type=Path, help="Write compact audit JSON here")
    parser.add_argument("--fetch", action="store_true", help="Fill missing shards from the public endpoint")
    args = parser.parse_args()
    if args.fetch:
        args.cache.mkdir(parents=True, exist_ok=True)
    report = compare(args.sqd, args.cache, args.fetch)
    atomic_write(args.output, (json.dumps(report, indent=2) + "\n").encode())
    print(json.dumps(report))
