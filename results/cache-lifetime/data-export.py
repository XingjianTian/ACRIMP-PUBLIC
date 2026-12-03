"""Rebuild the frozen first month from the archived raw frames, canonical writes and decoded reads."""
import gzip
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / 'data/raw'
FULL, READS = RAW / 'farcaster-full', RAW / 'farcaster-full-reads'
OUT = ROOT / 'work/cache-lifetime'
OUT.mkdir(exist_ok=True, parents=True)
first = 112034650
days = 30
blocks_per_day = 43200
start_ts = 1699668077


def rows(path):
    with gzip.open(path, 'rt') as stream:
        yield from map(json.loads, stream)


def pairs(items):
    return ','.join(f'{key[2:]}={value}' for key, value in items)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


with gzip.open(FULL / 'initial.json.gz', 'rt') as f:
    state = json.load(f)
start_keys = len(state)
assert start_keys == 194065
canonical = iter(rows(FULL / 'writes.jsonl.gz'))
nxt = next(canonical)
totals = Counter()
source_digest, answers_digest = hashlib.sha256(), hashlib.sha256()
daily = []
prev = b''
tmp = OUT / 'inputs.tsv.pending'
with tmp.open('w', encoding='ascii', newline='\n') as out:
    for key, value in sorted(state.items()):
        out.write(f'I\t{key[2:]}\t{value}\n')
    for day in range(days):
        frames = {}
        daylo = first + day * blocks_per_day
        for block in rows(READS / 'days' / f'{day:02}-calls.jsonl.gz'):
            head = block['header']
            b = head['number']
            assert daylo <= b < daylo + blocks_per_day and head['timestamp'] == start_ts + 2 * (b - first)
            txs = {t['transactionIndex']: t['hash'] for t in block['transactions']}
            for frame in block['traces']:
                key = b, frame['transactionIndex'], tuple(frame['traceAddress'])
                assert key not in frames
                frames[key] = frame['action']['from'], txs[key[1]]
        counts = Counter()
        for row in rows(READS / 'decoded' / f'{day:02}-reads.jsonl.gz'):
            caller, tx = frames[row['b'], row['txi'], tuple(row['path'])]
            assert tx == row['tx'] and row['ts'] == start_ts + 2 * (row['b'] - first)
            pos = struct.pack('>III', row['b'], row['txi'], row['i'])
            assert pos > prev
            prev = pos
            keys, values = row['q'], row['expected']
            assert keys and [state.get(k, 0) for k in keys] == values
            out.write(f'Q\t{pos.hex()}\t{caller[2:]}\t{caller[2:]}\t{pairs(zip(keys,values))}\n')
            answers_digest.update(pos + bytes([len(keys)]))
            source_digest.update(pos + bytes.fromhex(caller[2:]) + bytes([len(keys)]))
            for k,v in zip(keys,values):
                answers_digest.update(bytes.fromhex(k[2:]) + v.to_bytes(8,'big'))
                source_digest.update(bytes.fromhex(k[2:]))
            counts['queries'] += 1
            counts['key_reads'] += len(keys)
            for typ in ('writes', 'tentative', 'undo'):
                changes = row.get(typ, [])
                if not changes:
                    continue
                if typ == 'writes':
                    assert (row['b'],row['tx'],changes)==(nxt['b'],nxt['tx'],nxt['writes'])
                    nxt = next(canonical)
                counts[typ] += 1
                counts['key_writes'] += len(changes)
                out.write(f'W\t{pairs(changes)}\n')
                source_digest.update(bytes([len(changes)]))
                for k,v in changes:
                    source_digest.update(bytes.fromhex(k[2:]) + v.to_bytes(8,'big'))
                    if v: state[k] = v
                    else: del state[k]
            source_digest.update(b'\0')
        audit = json.loads((READS / 'decoded' / f'{day:02}-audit.json').read_text())
        assert [counts['queries'],counts['key_reads'],counts['writes'],len(state)] == [audit[k] for k in ('query_count','key_reads','writes','end_keys')]
        assert nxt['b'] >= daylo + blocks_per_day
        daily.append(dict(day=day, block_start=daylo, **counts, final_members=len(state)))
        totals.update(counts)
meta=dict(block_start=first, block_end_exclusive=first+days*blocks_per_day, blocks_per_day=blocks_per_day, start_timestamp=start_ts, initial_members=start_keys, final_members=len(state), **totals, write_groups=sum(totals[k] for k in ('writes','tentative','undo')), input_sha256=sha(tmp), benchmark_source_sha256=source_digest.hexdigest(), read_answers_sha256=answers_digest.hexdigest(), daily=daily)
reference = json.loads(Path(__file__).with_name('data-manifest.json').read_text())
assert meta == reference, 'Reconstructed input does not match the frozen manifest'
tmp.replace(OUT / 'inputs.tsv')
(OUT / 'inputs.json').write_text(json.dumps(meta, indent=2)+'\n')
print(json.dumps({k:v for k,v in meta.items() if k!='daily'}))
