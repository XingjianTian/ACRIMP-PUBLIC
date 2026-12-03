import unittest
from unittest.mock import patch
from screening.binding_workloads import page_session, policies
from screening.daily_binding import auth, replay as r


class PageSession(unittest.TestCase):
    def setUp(self):
        self.a = bytes(20)
        self.b = self.a[:-1] + b"\x01"
        self.state = auth.State({self.a: 7})
        self.c = policies.make_client("incremental", 1)
        self.memo = r.NodeMemo(True)
        self.history = {}

    def read(self, seq, truth, fn=page_session.push):
        row = r.Row(seq, 0, 0, "", "lookup", (self.a, self.b), (), truth)
        return fn(row, self.c, self.memo, self.state, self.history)

    def update(self):
        self.history[0, self.state.shard_root(0)] = self.state.page(0)
        self.state.update([(self.a, 0), (self.b, 7)])

    def test_shadow_patch_cold_reacquisition(self):
        self.assertEqual(self.read(1, (7, 0))["pages"], 1)
        self.update()
        patch_reply = self.read(2, (0, 7))
        self.assertEqual((patch_reply["patches"], patch_reply["retries"]), (1, 0))
        self.c.evict(0)
        self.assertEqual(self.read(3, (0, 7))["pages"], 1)

    def test_wrong_base_and_truncated_patch_rejected(self):
        self.read(1, (7, 0))
        self.update()
        with patch.object(r, "response", return_value=b"D\x01"):
            with self.assertRaisesRegex(ValueError, "commitment"):
                self.read(2, (0, 7))

    def test_public_version_ticket_updates_in_one_round(self):
        self.read(1, (7, 0), page_session.tagged)
        self.update()
        data = self.read(2, (0, 7), page_session.tagged)
        self.assertEqual((data["patches"], data["retries"]), (1, 0))
        self.assertFalse(hasattr(self.memo, "page_shadow"))

    def test_reset_requires_cold_acquisition(self):
        self.read(1, (7, 0))
        self.memo = r.NodeMemo(True)
        with self.assertRaisesRegex(ValueError, "cold restart"):
            self.read(2, (7, 0))
