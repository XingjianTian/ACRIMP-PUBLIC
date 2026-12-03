# ACRIMP experiment guide

[Repository overview](../README.md) · [简体中文简介](../README.zh-CN.md)

## Setup

Use CPython 3.14. Run the commands from the repository root in a POSIX shell. The data acquisition steps also require `curl` and access to public archival endpoints.

```sh
git clone https://github.com/XingjianTian/ACRIMP-PUBLIC.git
cd ACRIMP-PUBLIC
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH=.
export PYTHONHASHSEED=0
```

## Offline smoke test

```sh
python -m unittest discover -s tests -v
python results/cache-lifetime/replay.py --rep 0 --ttl 0 1 \
  --arms compact-deep compact-leaf compact-frontier pickle-demand miller-both-side \
  --input examples/synthetic/inputs.tsv --output-dir work/smoke
```

The fixture has ten synthetic queries and two write groups. All arms should agree on the verified roots and answers. The three compact arms and PICKLE should each report 2,716 application bytes in the continuous session and 3,670 bytes with a daily reset. The Miller port should report 2,710 and 3,660 bytes, respectively. These are smoke-test expectations for the included fixture.

In the JSON results, application traffic is `stats.all.request_B + stats.all.reply_B`. The bidirectional count covers protocol requests and replies. Compare `roots_answers_sha256` across arms and `wire_sha256` across repetitions of the same arm. Runtime fields depend on the host.

## Farcaster 30-day replay

The replay uses Optimism mainnet IdRegistry execution in blocks `[112034650, 113330650)` (2023-11-11 to 2023-12-11 UTC). It reconstructs the ordered address-to-FID mapping, queries, and state changes. The trace measures on-chain call frames, including the relevant reads that occur inside reverted execution. The sources are [Optimism archival RPC](https://mainnet.optimism.io), the [SQD Optimism Portal](https://portal.sqd.dev/datasets/optimism-mainnet/stream), and the [public IdRegistry ABI](https://optimism.blockscout.com/api/v2/smart-contracts/0x00000000fc6c5f01fc30151999387bb99a9f489b).

### Reconstruct the input

The first four commands reconstruct state at the month boundary. The subsequent collectors prepare the surrounding 90-day archive used by the decoder. The export takes its first 30 days and checks the result against the [frozen manifest](../results/cache-lifetime/data-manifest.json). Keep generated data locally. Acquisition time depends on the archive services. The decoder uses archival transaction traces to confirm out-of-gas reads and failed ancestor boundaries.

```sh
python data/raw/farcaster-daily/initial.py
python data/raw/farcaster-daily/trace_fetch.py
python data/raw/farcaster-daily/fetch_call_census.py
python data/raw/farcaster-daily/trace_replay.py

python data/raw/farcaster-full/collect.py
python data/raw/farcaster-full/decode.py
curl -fsSL https://optimism.blockscout.com/api/v2/smart-contracts/0x00000000fc6c5f01fc30151999387bb99a9f489b \
  | python -c 'import json, sys; json.dump(json.load(sys.stdin)["abi"], sys.stdout)' \
  > data/raw/farcaster-full-reads/abi.json
python data/raw/farcaster-full-reads/long_calls.py
python data/raw/farcaster-full-reads/decode_long.py
python results/cache-lifetime/data-export.py
```

The resulting `work/cache-lifetime/inputs.tsv` has SHA-256 `49909775315c0acefcee8d00363e7b3b91e6379fa6f834d07dedc9cfe5f2b687`, with 66,513 queries and 15,290 write groups. If you already have an independently prepared matching TSV, place it at that path and copy the frozen manifest to `work/cache-lifetime/inputs.json`.

### Run and compare

```sh
# All seven arms with daily cache resets.
python results/cache-lifetime/replay.py --rep 0 --ttl 1
python results/cache-lifetime/service-mechanism-replay.py
```

The cache limit is 1 MiB per caller. `proofcache` is the implementation label for complete ACRIMP, and `cmp-router` is cached compact with the same snapshot controller. The `compact-deep` and `compact-leaf` arms isolate stopping depth with snapshot routing disabled.

| Arm | Application bytes with daily resets |
| --- | ---: |
| `proofcache` | 20,932,667 |
| `cmp-router` | 21,415,157 |
| `compact-deep` | 20,866,154 |
| `compact-leaf` | 20,963,692 |

The [comparison ledger](../results/cache-lifetime/analysis-comparison.csv) includes all reset periods. The [selection ledger](../results/comparison-design/selector.csv) reports each subset against its own leaf-only traffic. In the signature-service switch subset, internal-node stopping saves 82,614 of 976,240 B across 3,590 queries.

To reconstruct all Python replay arms across all cache lifetimes and run the ledger checks, use the following commands. The driver skips completed arm, lifetime, and repetition combinations in its output directory.

```sh
for rep in 0 1 2; do
  python results/cache-lifetime/replay.py --rep "$rep" --ttl 0 1 3 7
done
python results/cache-lifetime/replay_checks.py
```

The driver writes `results/cache-lifetime/outputs/`. Its per-query CSVs include caller addresses for local verification.

## Uniswap V2 Router02 replay

This matched ablation uses Ethereum mainnet blocks `[11000000, 11010000)`. The [protocol](../results/uniswap-v2-router02/protocol.json) records the factory, router, window selection, and matching criteria. It starts with the complete pre-window pair registry. It includes committed Router02-to-factory `getPair` calls and all committed pair creations in the window.

```sh
python results/uniswap-v2-router02/collect.py all
python results/uniswap-v2-router02/build_input.py
python results/uniswap-v2-router02/replay.py
```

The collector uses [CryptoHouse](https://crypto.clickhouse.com/) for factory events, the [SQD Ethereum Portal](https://portal.sqd.dev/datasets/ethereum-mainnet/stream) for execution frames, and archival Ethereum RPC for the factory count at each boundary. The build step checks pair addresses, event order, and actual query answers. For an independent check of the SQD call census against CryptoHouse, use:

```sh
mkdir -p work/router02-crosscheck
python results/uniswap-v2-router02/crosscheck.py --fetch \
  --sqd results/uniswap-v2-router02/window-calls.json.gz \
  --cache work/router02-crosscheck --output work/router02-crosscheck/audit.json
```

Expect 9,127 queries, 322 committed pair creations, and 1,299,503 application bytes for each arm. The `all` rows of the generated `bench-uniswap-v2-router02-summary.csv` give the paired traffic totals. The generated `reuse-uniswap-v2-router02.json` gives the digest and framing attribution.
