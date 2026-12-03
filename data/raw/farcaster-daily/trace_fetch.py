"""Fetch public Farcaster registry logs and optional call traces for the fixed daily pilot."""
import concurrent.futures
import gzip
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = HERE.parents[2] / "work" / "daily-trace"
URL = "https://mainnet.optimism.io"
REG = "0x00000000fc6c5f01fc30151999387bb99a9f489b"
LO, HI = 111905050, 112034649


def rpc(method, params, url=URL):
    data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    proc = subprocess.run(["curl", "-fLsS", "--max-time", "25", "--retry", "3", "--compressed", "-H", "Content-Type: application/json", "--data", data, url], capture_output=True, text=True)
    if proc.returncode:
        raise ValueError(proc.stderr)
    body = json.loads(proc.stdout)
    if "result" not in body:
        raise ValueError(body)
    return body["result"]


def logs(lo, hi):
    path = WORK / f'events-{lo}-{hi}.json.gz'
    if path.exists():
        return json.loads(gzip.decompress(path.read_bytes()))
    try:
        rows = rpc("eth_getLogs", [{"address": REG, "fromBlock": hex(lo), "toBlock": hex(hi)}])
    except ValueError:
        if lo == hi: raise
        mid = (lo + hi) // 2
        rows = logs(lo, mid) + logs(mid + 1, hi)
    path.write_bytes(gzip.compress(json.dumps(rows, separators=(",", ":")).encode(),mtime=0))
    return rows


def main():
    WORK.mkdir(exist_ok=True,parents=True)
    starts=range(LO,HI+1,9000)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        rows=[r for batch in pool.map(lambda v:logs(v,min(v+8999,HI)),starts) for r in batch]
    assert rows==sorted(rows,key=lambda r:(int(r["blockNumber"],16),int(r["logIndex"],16)))
    assert len(rows)==len({(r['transactionHash'],r['logIndex']) for r in rows})
    (HERE/'trace-logs.json.gz').write_bytes(gzip.compress(json.dumps(rows,separators=(',',':')).encode(),mtime=0))
    from collections import Counter
    print(len(rows),Counter(r['topics'][0] for r in rows),flush=True)


if __name__ == "__main__": main()
