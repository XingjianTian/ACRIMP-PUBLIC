"""Download IdRegistry call frames and their transaction status. Ranges never skip a cursor."""
import concurrent.futures
import gzip
import json
from pathlib import Path
import subprocess
import time

OUT = Path(__file__).resolve().parent
WORK = OUT.parents[2] / "work" / "daily-census"
REGISTRY = "0x00000000fc6c5f01fc30151999387bb99a9f489b"
URL = "https://portal.sqd.dev/datasets/optimism-mainnet/stream"
FIRST, LAST = 111905050, 112034649

def fetch(lo, hi):
    req = {
        "type":"evm", "fromBlock":lo, "toBlock":hi,
        "fields":{
            "block":{"number":True,"hash":True,"timestamp":True},
            "transaction":{"transactionIndex":True,"hash":True,"status":True},
            "trace":{k:True for k in ["transactionIndex","traceAddress","type","callType","callFrom","callTo","callInput","callResultOutput","error","revertReason"]},
        },
        "traces":[{"callTo":[REGISTRY],"transaction":True}]
    }
    for i in range(12):
        r = subprocess.run(["curl","--compressed","-LsS","--max-time","35","-H","Content-Type: application/json","-d",json.dumps(req),URL],capture_output=True)
        if not r.returncode and r.stdout.startswith(b'{"header"'):
            rows = [json.loads(line) for line in r.stdout.splitlines()]
            assert lo <= rows[-1]["header"]["number"] <= hi
            return rows
        if b'"message"' in r.stdout and b'overloaded' not in r.stdout and b'rate' not in r.stdout:
            raise ValueError(r.stdout[:500])
        time.sleep(min(8, i+1))
    raise RuntimeError((lo,hi,r.stdout[:250],r.stderr[:100]))

def chunk(lo):
    hi = min(LAST,lo + 4999)
    path = WORK / f"frames-v2-{lo}-{hi}.json.gz"
    if path.exists():
        return json.loads(gzip.decompress(path.read_bytes()))
    cursor, rows = lo, []
    while cursor <= hi:
        segment = fetch(cursor,hi)
        rows.extend(segment)
        cursor=segment[-1]["header"]["number"] + 1
    path.write_bytes(gzip.compress(json.dumps(rows,separators=(",",":")).encode(),mtime=0))
    return rows

def main():
    WORK.mkdir(exist_ok=True,parents=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        blocks=[b for group in pool.map(chunk,range(FIRST,LAST+1,5000)) for b in group if b.get("traces")]
    assert all(a["header"]["number"] < b["header"]["number"] for a,b in zip(blocks,blocks[1:]))
    out=OUT/"call-census.jsonl.gz"
    out.write_bytes(gzip.compress(b"".join(json.dumps(b,separators=(",",":")).encode()+b"\n" for b in blocks),mtime=0))
    print(len(blocks),"blocks",sum(len(b["traces"]) for b in blocks),"frames")
if __name__=="__main__":
    main()
