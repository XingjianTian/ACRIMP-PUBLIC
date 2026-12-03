"""Keep the real-trace attribution consistent with the six frozen mechanism traces."""
import unittest

from screening.binding_workloads import adaptive_directory, fresh72_reuse, miller_six, paper_pickle_bench
from screening.daily_binding import auth, replay


class TestReuseAttribution(unittest.TestCase):
    def test_first_use_requires_later_frontier_and_unchanged_digest(self):
        for origin, outcome in miller_six.CASES:
            with self.subTest(origin=origin, outcome=outcome):
                keys = miller_six.KEYS
                initial = {k: i + 1 for i, k in enumerate(keys)}
                state = auth.State(initial)
                seed_nodes = [miller_six.N67]
                if origin == "stale":
                    seed_nodes.extend((miller_six.N45, miller_six.N47))
                seeds = {n: adaptive_directory.current(state, n) for n in seed_nodes}
                state.update([(keys[4], 24)])
                sessions = [paper_pickle_bench.clients(mode, None)
                            for mode in ("compact-deep", "compact-leaf")]
                for client, sender in sessions:
                    for memo in (client.memo, sender):
                        for n, digest in seeds.items():
                            memo.tree[n] = digest
                history, epochs = fresh72_reuse.History(), [0] * 512
                costs = []
                for seq, shard in enumerate((0, 2 if outcome == "left" else 6), 1):
                    if outcome == "write" and seq == 2:
                        state.update([(keys[4], 42)])
                        epochs[miller_six.N45] += 1
                    row = replay.Row(seq, 0, 0, "", "query", (keys[shard],), (), (initial[keys[shard]],))
                    costs.append(history.exchange(row, b"caller", state, *sessions, seq, epochs))
                self.assertEqual(costs[0], [435, 421])
                self.assertEqual(sum(bool(a["first_direct"]) for a in history.assets), int(outcome == "reuse"))
                self.assertEqual(history.counter["first_use_shadow_net_B"], 33 if outcome == "reuse" else 0)
