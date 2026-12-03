# ACRIMP 实验复现

[English](README.md) · [实验指南](docs/REPRODUCIBILITY.md)

ACRIMP 在连续查询不断变化的键值索引时，复用已验证的 Merkle 节点摘要。本仓库提供回放代码、匹配的对照方法、合成示例，以及从公开链上来源重建 Farcaster 和 Uniswap V2 Router02 实验的步骤。

- [离线验证](docs/REPRODUCIBILITY.md#offline-smoke-test)使用随仓库提供的合成数据，检查读、写、删除和会话重置。
- [Farcaster 30 天回放](docs/REPRODUCIBILITY.md#farcaster-30-day-replay)包含 66,513 次查询。在每天清空缓存的设置下，完整 ACRIMP 比采用同一快照控制器的缓存紧凑多重证明少传 2.25%。关闭快照路由并单独比较节点选择时，整体少传 0.47%。
- [Uniswap V2 Router02 回放](docs/REPRODUCIBILITY.md#uniswap-v2-router02-replay)包含 9,127 次查询。内部节点停止和仅叶节点下降两组的流量同为 1,299,503 B。
- [受控 ENS 汇总](results/ens-controlled/method-summary.csv)记录了五个重访率下的对照结果。完整 ACRIMP 在这五组中均比缓存紧凑证明多传字节。

实证数据由指南中的脚本通过公开来源重新采集，产生的原始输入和逐查询输出保存在本地。
