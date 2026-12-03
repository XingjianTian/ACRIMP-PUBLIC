# ACRIMP 实验复现

[English](README.md) · [实验指南](docs/REPRODUCIBILITY.md)

客户端每次查询链下索引，都要用对应版本的 Merkle 根验证答案。一次写入改变某个分支后，未受影响分支的摘要仍可能用在后续证明里。ACRIMP 决定哪些摘要需要传输，哪些可以由客户端用已验证的缓存重建或直接复用。

## 两次查询间，缓存是怎么复用的

![四幅 Merkle 树示意图，对比一次写入前后两种方法发送和复用的节点摘要](docs/figures/fig-walkthrough.png)

1. 两组从同样的缓存出发。查询 3,630 需要节点 5 的摘要。叶节点对照直接发送节点 5，自适应方法发送节点 10，让客户端用它和缓存里的节点 11 重建节点 5。验证通过后，客户端保留节点 10。这次查询的位置编码多用了 14 B。
2. 中间的一次写入更新了子树 22，使祖先节点 11 和 5 的缓存摘要失效。节点 10 没受影响。
3. 查询 3,636 时，两组都要发送更新后的节点 22。自适应方法可以直接复用节点 10，少传 32 B。图中两次查询合计从 922 B 降到 904 B。

这两次查询选自一段独立的 72 小时 Farcaster 回放。图中关闭了快照路由，用来观察节点选择本身的作用。

## 复现入口与结果

本仓库提供回放代码、匹配的对照方法、合成示例，以及从公开链上来源重建 Farcaster 和 Uniswap V2 Router02 实验的步骤。

- [离线验证](docs/REPRODUCIBILITY.md#offline-smoke-test)使用随仓库提供的合成数据，检查读、写、删除和会话重置。
- [Farcaster 30 天回放](docs/REPRODUCIBILITY.md#farcaster-30-day-replay)包含 66,513 次查询。在每天清空缓存的设置下，完整 ACRIMP 比采用同一快照控制器的缓存紧凑多重证明少传 2.25%。关闭快照路由并单独比较节点选择时，整体少传 0.47%。
- [Uniswap V2 Router02 回放](docs/REPRODUCIBILITY.md#uniswap-v2-router02-replay)包含 9,127 次查询。内部节点停止和仅叶节点下降两组的流量同为 1,299,503 B。
- [受控 ENS 汇总](results/ens-controlled/method-summary.csv)记录了五个重访率下的对照结果。完整 ACRIMP 在这五组中均比缓存紧凑证明多传字节。

在[指南的结果图](docs/REPRODUCIBILITY.md#interpret-the-farcaster-results)里，可以看到缓存清空频率和查询分组如何影响 Farcaster 回放的流量结果。

实证数据由指南中的脚本通过公开来源重新采集，产生的原始输入和逐查询输出保存在本地。
