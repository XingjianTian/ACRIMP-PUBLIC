"""Ordered 90-day SQD census, streaming one compressed raw frame file per day."""
import concurrent.futures
import gzip
import json
from collect import HERE,FIRST,census

DAYS=90
PER_DAY=43200
DAILY = HERE/'days'

def fetch_day(day):
    lo=FIRST+day*PER_DAY
    hi=lo+PER_DAY-1
    path=DAILY/f'{day:02}-calls.jsonl.gz'
    if path.exists():
        return path
    tmp=path.with_suffix('.pending')
    cursor=lo
    nblocks=nframes=streams=0
    with gzip.open(tmp,'wb',compresslevel=3) as output:
        while cursor<=hi:
            group=census.fetch(cursor,hi)
            latest=cursor-1
            for b in group:
                num=b['header']['number']
                assert cursor<=num<=hi and num>latest
                latest=num
                if b.get('traces'):
                    output.write(json.dumps(b,separators=(',',':')).encode()+b'\n')
                    nframes+=len(b['traces'])
                    nblocks+=1
            streams+=1
            cursor=latest+1
    tmp.replace(path)
    print(day,lo,hi,nblocks,nframes,streams,flush=True)
    return path

def main():
    DAILY.mkdir(exist_ok=True)
    # The adjacent native sample already has a complete, cursor-checked capture.
    if (HERE/'call-census.jsonl.gz').exists():
        blocks=[json.loads(l) for l in gzip.open(HERE/'call-census.jsonl.gz')]
        for day in range(3):
            path=DAILY/f'{day:02}-calls.jsonl.gz'
            if not path.exists():
                with gzip.open(path,'wb') as f:
                    for b in blocks:
                        if (b['header']['number']-FIRST)//PER_DAY==day:
                            f.write(json.dumps(b,separators=(',',':')).encode()+b'\n')
    # Each independent day advances through and includes its terminal block before publication.
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        paths=list(pool.map(fetch_day,range(DAYS)))
    assert len(paths)==DAYS and all(p.exists() for p in paths)
if __name__=='__main__':
    main()
