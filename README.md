# ACRIMP

Adaptive Cache Reuse for Incremental Merkle Proofs in Verifiable Off-Chain Queries

[简体中文](README.zh-CN.md) · [Experiment guide](docs/REPRODUCIBILITY.md)

An off-chain query client verifies each answer against a versioned Merkle root. When a write changes one branch, digests from untouched branches can still be useful. ACRIMP chooses which digests to send and which the client can reconstruct or reuse from its verified cache.

This repository contains the replay code, matched baselines, and instructions for reconstructing the Farcaster and Router02 workloads from public blockchain sources.

- [Run the offline smoke test](docs/REPRODUCIBILITY.md#offline-smoke-test)
- [Reconstruct and replay Farcaster](docs/REPRODUCIBILITY.md#farcaster-30-day-replay)
- [Reconstruct and replay Router02](docs/REPRODUCIBILITY.md#uniswap-v2-router02-replay)

## How reuse works across two queries

![Four Merkle tree panels comparing which digests are sent and reused before and after a write](docs/figures/fig-walkthrough.png)

1. Both arms start with the same cache. Query 3,630 needs the digest of node 5. The leaf-only arm sends node 5. The adaptive arm sends node 10, and the verifier combines it with cached node 11 to reconstruct node 5. The verifier keeps node 10 after checking the proof. Encoding the positions costs the adaptive arm 14 extra bytes on this query.
2. A write changes subtree 22, making the cached digests of its ancestors, nodes 11 and 5, stale. Node 10 is untouched.
3. At query 3,636, both arms send the updated digest of node 22. The adaptive arm reuses node 10 and saves 32 bytes. Across the two shown queries it uses 904 B versus 922 B for the leaf-only arm.

The figure shows two selected queries from a separate 72-hour Farcaster replay. It isolates the stopping rule with snapshot routing disabled. The workload totals below come from the experiments in the guide.

## What the replays found

| Experiment | What to compare | Reference result |
| --- | --- | --- |
| 30-day Farcaster replay, 66,513 queries | Complete ACRIMP vs. cached compact multiproofs with the same snapshot controller and daily cache resets | 20,932,667 vs. 21,415,157 B, a 2.25% reduction |
| Farcaster selection ablation, same workload | Internal-node stopping vs. strong leaf-only descent, with the same tree, codec, and cache and snapshot routing disabled | 0.47% fewer bytes overall and 8.46% fewer bytes on 3,590 signature-service address switches |
| Uniswap V2 Router02, 9,127 queries | The matched internal-node vs. leaf-only ablation with snapshot routing disabled | 1,299,503 B per arm |
| Controlled ENS resolver, five revisit rates | Complete ACRIMP vs. cached compact with the same snapshot controller | ACRIMP used more bytes at all five rates. [Aggregate results](results/ens-controlled/method-summary.csv) |

The [Farcaster results figure](docs/REPRODUCIBILITY.md#interpret-the-farcaster-results) shows how the traffic savings vary with cache reset frequency and caller group.

The code uses a deterministic benchmark-only key to authenticate replay checkpoints. External datasets and libraries retain their upstream terms. The original artifacts carry their existing copyright.
