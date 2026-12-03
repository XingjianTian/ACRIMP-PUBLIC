import unittest

from screening.binding_workloads import adaptive_directory as directory
from screening.binding_workloads import pickle_port as pickle
from screening.daily_binding import auth


def key(prefix):
    return bytes([prefix]) + bytes(19)


class PickleTest(unittest.TestCase):
    def test_patch_count_is_global_and_dynamic_last_subscriber_removes_entries(self):
        state = auth.State({key(2): 5})
        pub = pickle.Publisher()
        pub.subscribe("a", (2,), state)
        pub.subscribe("b", (2,), state)
        self.assertEqual(pub.issued_B, 8 * 32)
        self.assertEqual(len(pub.labels), 8)
        edits = [(key(3), 1)]
        state.update(edits)
        pub.update(state, edits)
        self.assertEqual(pub.patch_B, 32)  # sibling leaf 259 belongs to both verifiers
        self.assertEqual(pub.labels[259], state.shard_root(3))
        for who in ("b", "a"):
            pub.subscribe(who, (128,), state)
        self.assertNotIn(259, pub.labels)
        self.assertEqual(pub.labels.keys(), pickle.positions((128,)))
        self.assertEqual(pub.counts[2], 2)

    def test_remote_proof_matches_independent_compact_frontier_during_churn(self):
        state = auth.State({key(2): 5})
        pub = pickle.Publisher()
        send, recv = pickle.Memo(), pickle.Memo()
        fixed = directory.Memo("compact-frontier")
        fixed.state = state
        send.publisher = pub
        for scopes, edits in [
            ((2,), ()),
            ((2, 3), ((key(3), 9),)),
            ((17,), ((key(3), 0),)),
            ((2, 170), ((key(170), 7),)),
            ((2,), ((key(17), 8),)),
            ((2,), ()),
        ]:
            state.update(edits)
            pub.update(state, edits)
            pub.subscribe("a", scopes, state)
            for obj in (send, recv, fixed):
                obj.begin([key(i) for i in scopes])
                for s in scopes:
                    obj.tree[256 + s] = state.shard_root(s)
            packet = send.encode(b"")
            self.assertEqual(packet, fixed.encode(b""))
            proof = recv.decode(packet)
            self.assertEqual(
                auth.verify_top(state.root, scopes, proof),
                {s: state.shard_root(s) for s in scopes},
            )
            self.assertEqual(recv.tree, fixed.tree)

    def test_modified_global_map_value_is_rejected_by_remote(self):
        state = auth.State({key(2): 5})
        pub = pickle.Publisher()
        pub.subscribe("a", (2,), state)
        pub.labels[259] = bytes(32)
        send, recv = pickle.Memo(), pickle.Memo()
        send.publisher = pub
        for obj in (send, recv):
            obj.begin([key(2)])
            obj.tree[258] = state.shard_root(2)
        with self.assertRaisesRegex(ValueError, "root mismatch"):
            auth.verify_top(state.root, (2,), recv.decode(send.encode(b"")))
