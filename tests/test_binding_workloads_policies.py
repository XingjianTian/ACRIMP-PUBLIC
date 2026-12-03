import unittest
from unittest.mock import patch

from screening.binding_workloads.policies import NEVER, make_client
from screening.daily_binding import auth, replay


def address(prefix, tail):
    return bytes([prefix]) + tail.to_bytes(19, "big")


class TestWorkloadPolicies(unittest.TestCase):
    def test_rent_accumulates_only_uncached_demand_and_decays(self):
        prefix = 11
        keys = [address(prefix, i) for i in range(12)]
        client = make_client("rent", 25)
        client.t = 1
        self.assertEqual(client.mode(prefix, keys[:7]), b"P")
        digest = bytes(32)
        for k in keys[:7]:
            client.remember(k, 4, digest, digest)
        client.t = 2
        self.assertEqual(client.mode(prefix, keys[:7]), b"P")
        self.assertLess(client.reuse[prefix], 7 * 440)
        client.t += 512
        self.assertEqual(client.mode(prefix, keys[:8]), b"P")
        self.assertLess(client.reuse[prefix], 2 * 440)
        client.t += 1
        self.assertEqual(client.mode(prefix, [address(prefix, x) for x in range(40, 60)]), b"F")

    def test_bounded_probes_do_not_alias_distinct_addresses_or_empty_value(self):
        client = make_client("points", NEVER)
        keys = [address(3, 65536 * block) for block in range(7)]
        for i, k in enumerate(keys):
            client.remember(k, i, bytes(32), bytes(32))
        for i,k in enumerate(keys):
            result = client.cell(k)
            if result is not None:
                self.assertEqual(result[2], i)
        client.remember(keys[0], 0, bytes(32), bytes(32))
        self.assertEqual(client.cell(keys[0])[2], 0)
        self.assertIsNone(client.cell(address(99, 0)))

    def test_scattered_query_fills_budget_without_evicting_pending_patch(self):
        a, b = address(1, 9), address(2, 9)
        state = auth.State({a: 2, b: 3})
        history = {(i,state.shard_root(i)):state.page(i) for i in (1,2)}
        client = make_client("incremental", 1)
        memo = replay.NodeMemo(True)
        # Enough room to keep either complete page, but not both.
        cap = client.size + 149
        def query(seq, keys, values):
            row = replay.Row(111905050, 0, seq, "example", "lookup", tuple(keys),
                             (),tuple(values))
            result = replay.execute(row, client, memo, state, history)
            self.assertLessEqual(result["peak_cache_B"],cap)
            return result

        with patch.object(replay, "LIMIT", cap):
            query(0, [b], [3])
            self.assertIsNotNone(client.pages[2])
            state.update([(b, 5)])
            history[2,state.shard_root(2)]=state.page(2)
            result = query(1, [a, b], [2, 5])
            self.assertEqual(result["patches"], 1)
            self.assertIsNone(client.pages[1])
            self.assertIsNotNone(client.pages[2])
