import hmac
import unittest

from screening.binding_workloads import hybrid_engine as hybrid
from screening.binding_workloads.adaptive_directory_bench import ServingState
from screening.daily_binding import replay as r


def key(n):
    return n.to_bytes(20, "big")


def row(i, q, truth):
    return r.Row(i, 0, 0, "", "test", tuple(q), (), tuple(truth))


class HybridEngineTest(unittest.TestCase):
    def test_uint_snapshot_delta_absence_and_tampering(self):
        initial = {key(i): 100 + i for i in range(1, 5)}
        state, prices = ServingState(initial), hybrid.PriceBook(initial, False)
        s = hybrid.Session("capacity")
        q = (key(1), key(99))
        first = s.query(row(1, q, (101, 0)), state, prices, r.DOMAIN)
        self.assertEqual(
            (first["rounds"], first["snapshot_n"], first["payload_B"]), (1, 1, 4 * 52)
        )
        writes = [(key(1), 0), (key(99), 2**100 + 11)]
        prices.observe(writes, state)
        state.update(writes)
        now = row(2, q, (0, 2**100 + 11))
        record = s.query(now, state, prices, r.DOMAIN)
        self.assertEqual((record["delta_n"], record["payload_B"]), (1, 2 * 52))
        # A valid checkpoint with an unrelated table body cannot replace the live cache.
        head = now.version() + state.root
        bad = (
            head
            + hmac.digest(r.KEY, r.DOMAIN + head, "sha256")
            + b"F"
            + key(1)
            + (1).to_bytes(32, "big")
        )
        with self.assertRaises(ValueError):
            s.table.accept(now.version(), bad, r.DOMAIN)
        self.assertEqual(s.table.lookup(key(99)), 2**100 + 11)
        self.assertEqual(
            s.query(row(3, q, (0, 2**100 + 11)), state, prices, r.DOMAIN)[
                "unchanged_n"
            ],
            1,
        )

    def test_rent_and_count_hints_only_apply_to_next_read(self):
        initial = {key(i): 1 for i in range(1, 14)}
        for policy in ("rent", "count"):
            state, prices = ServingState(initial), hybrid.PriceBook(initial, True)
            s = hybrid.Session(policy)
            q = row(1, (key(3),), (1,))
            first = s.query(q, state, prices, r.DOMAIN)
            self.assertEqual(
                (first["deep_n"], first["enter_n"], first["control_B"]), (1, 0, 1)
            )
            if policy == "count":
                self.assertFalse(s.want_full)  # 256 < 13*20.
                self.assertEqual(s.query(q, state, prices, r.DOMAIN)["deep_n"], 1)
            self.assertTrue(s.want_full)
            self.assertIsNone(s.table)
            self.assertEqual(s.query(q, state, prices, r.DOMAIN)["snapshot_n"], 1)
            self.assertIsNone(s.deep)
            self.assertEqual(s.query(q, state, prices, r.DOMAIN)["unchanged_n"], 1)
            prices.allow_full = False
            declined = s.query(q, state, prices, r.DOMAIN)
            self.assertEqual(
                (declined["rounds"], declined["exit_n"], declined["control_B"]),
                (2, 1, 14),
            )
            self.assertIsNone(s.table)
            prices.allow_full = True
            # No cursor reuse on reentry: a fresh full image is necessary.
            for _ in range(40):
                decision = s.query(q, state, prices, r.DOMAIN)
                if decision["enter_n"]:
                    self.assertEqual(decision["snapshot_n"], 1)
                    break
            else:
                self.fail("did not reconsider admission")

    def test_size_crosses_capacity(self):
        # Force a real conservative capacity crossing with a functioning deep client.
        initial = {key(i): 1 for i in range(4500)}
        state, prices = ServingState(initial), hybrid.PriceBook(initial, True)
        s = hybrid.Session("capacity", limit=hybrid.ROUTE_STORAGE + 65536 + 64 * 4500)
        q = row(1, (key(123),), (1,))
        self.assertEqual(s.query(q, state, prices, r.DOMAIN)["snapshot_n"], 1)
        edit = [(key(4500), 1)]
        prices.observe(edit, state)
        state.update(edit)
        declined = s.query(q, state, prices, r.DOMAIN)
        self.assertEqual(
            (declined["exit_n"], declined["deep_n"], declined["rounds"]), (1, 1, 2)
        )
        self.assertLessEqual(declined["peak_B"], s.limit)
        new = hybrid.Session("capacity", limit=s.limit)
        self.assertEqual(new.query(q, state, prices, r.DOMAIN)["rounds"], 2)
        self.assertEqual(new.query(q, state, prices, r.DOMAIN)["rounds"], 1)
