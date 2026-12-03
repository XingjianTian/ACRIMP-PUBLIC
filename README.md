# ACRIMP

Adaptive Cache Reuse for Incremental Merkle Proofs in Verifiable Off-Chain Queries

[简体中文](README.zh-CN.md) · [Experiment guide](docs/REPRODUCIBILITY.md)

ACRIMP reuses verified Merkle node digests across successive queries to an evolving key-value index. This repository provides the replay implementation, matched baselines, a synthetic smoke test, and instructions for reconstructing two empirical workloads from public blockchain sources.

| Experiment | What to compare | Reference result |
| --- | --- | --- |
| 30-day Farcaster replay, 66,513 queries | Complete ACRIMP vs. cached compact multiproofs with the same snapshot controller and daily cache resets | 20,932,667 vs. 21,415,157 B, a 2.25% reduction |
| Farcaster selection ablation, same workload | Internal-node stopping vs. strong leaf-only descent, with the same tree, codec, and cache and snapshot routing disabled | 0.47% fewer bytes overall and 8.46% fewer bytes on 3,590 signature-service address switches |
| Uniswap V2 Router02, 9,127 queries | The matched internal-node vs. leaf-only ablation with snapshot routing disabled | 1,299,503 B per arm |
| Controlled ENS resolver, five revisit rates | Complete ACRIMP vs. cached compact with the same snapshot controller | ACRIMP used more bytes at all five rates. [Aggregate results](results/ens-controlled/method-summary.csv) |

- [Run the offline smoke test](docs/REPRODUCIBILITY.md#offline-smoke-test)
- [Reconstruct and replay Farcaster](docs/REPRODUCIBILITY.md#farcaster-30-day-replay)
- [Reconstruct and replay Router02](docs/REPRODUCIBILITY.md#uniswap-v2-router02-replay)

The code uses a deterministic benchmark-only key to authenticate replay checkpoints. External datasets and libraries retain their upstream terms. The original artifacts carry their existing copyright.
