import unittest
from unittest.mock import patch

from screening.binding_workloads import (
    adaptive_cohort,
    adaptive_cost,
    policies,
)
from screening.binding_workloads import (
    adaptive_directory as d,
)
from screening.binding_workloads import adaptive_fused as fused
from screening.daily_binding import auth
from screening.daily_binding import replay as r


def key(prefix, n=0):
    return bytes([prefix]) + n.to_bytes(19, "big")


class DirectoryTest(unittest.TestCase):
    def test_dynamic_correction_and_tampering(self):
        state = auth.State({key(2): 5, key(9): 7})
        send, receive = d.Memo("deep"), d.Memo("deep")
        send.state = state
        for prefix, change in [(2, ()), (9, ((key(9), 8),)), (2, ((key(9), 0),))]:
            if change:
                state.update(change)
            for peer in [send, receive]:
                peer.begin([key(prefix)])
            packet = send.encode(state.top_proof([prefix]))
            proof = receive.decode(packet)
            self.assertEqual(
                auth.verify_top(state.root, [prefix], proof)[prefix],
                state.shard_root(prefix),
            )
            self.assertEqual(send.tree, receive.tree)
        receive.begin([key(2)])
        with self.assertRaises(ValueError):
            receive.decode(b"L\0")

    def test_derived_leaf_bound_to_signed_root(self):
        keys = (key(2), key(7))
        state = auth.State({keys[0]: 17})
        row = r.Row(1, 0, 0, "", "lookup", keys, (), (17, 0))

        def new_pair():
            c = policies.make_client("points", 65535)
            c.memo = d.Memo("frontier")
            c.memo.begin(keys)
            m = d.Memo("frontier")
            m.state = state
            return c, m

        c, m = new_pair()
        fused.execute(row, c, m, state, {})
        self.assertEqual(c.cell(keys[0])[2], 17)
        original = auth.recover_points

        def corrupt(prefix, query, proof):
            _root, values = original(prefix, query, proof)
            return bytes(32), values

        c, m = new_pair()
        with (
            patch.object(auth, "recover_points", corrupt),
            self.assertRaises(ValueError),
        ):
            fused.execute(row, c, m, state, {})
        self.assertIsNone(c.cell(keys[0]))

    def test_incomplete_frontier_and_journal_are_rejected(self):
        from screening.binding_workloads.adaptive_journal import Journal

        for packet in (
            b"C",
            b"J" + bytes([2]) + bytes(34),
            b"C" + bytes([2, 0]) + bytes(32),
        ):
            memo = Journal("journal-frontier-4")
            memo.begin([key(3)])
            with self.assertRaises(ValueError):
                memo.decode(packet)

    def test_server_only_uses_repairable_descendants(self):
        state = auth.State({key(1): 1})
        m = d.Memo("deep")
        m.tree[2] = d.current(state, 2)
        self.assertEqual(m.repair_node(state, 1), 3)
        m.tree[6] = d.current(state, 6)
        self.assertEqual(m.repair_node(state, 1), 7)

    def test_cache_changes_choice_with_same_key_count(self):
        c = adaptive_cost.Cost("cost")
        keys = [key(0, n) for n in range(32)]
        c.page_price = 2000
        self.assertEqual(c.mode(0, keys), b"F")
        for k in keys:
            c.remember(k, 1, bytes(32), bytes(32))
        self.assertEqual(c.mode(0, keys), b"P")
        a = adaptive_cohort.Cohort("cohort4")
        groups = {s: [key(s, n) for n in range(12)] for s in (3, 7)}
        a.inspect(groups)
        self.assertEqual(a.mode(3, groups[3]), b"P")
        a.t += 1
        a.inspect(groups)
        self.assertEqual(a.mode(3, groups[3]), b"F")


if __name__ == "__main__":
    unittest.main()
