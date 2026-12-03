import unittest

from screening.binding_workloads import adaptive_encoding as codec
from screening.daily_binding import auth


class AdaptiveEncoding(unittest.TestCase):
    def test_same_root_and_tampering(self):
        k = bytes.fromhex("04" + "00" * 19)
        other = bytes.fromhex("04" + "01" * 19)
        state = auth.State({k: 42, other: 73})
        sender, receiver = codec.Dictionaries(), codec.Dictionaries()
        for _ in range(2):
            for point, proof in (
                (False, state.top_proof([4])),
                (True, state.point_proof(4, [k])),
            ):
                head, nodes = sender.plan(proof, point, bytes([4]))
                lengths = codec.lengths(head, nodes)
                mode = codec.choose(lengths)
                packet = codec.pack(head, nodes, mode)
                restored = receiver.decode(packet, point, bytes([4]))
                self.assertEqual(proof, restored)
                self.assertEqual(lengths[mode], len(packet))
                if point:
                    self.assertEqual(
                        auth.verify_points(4, state.shard_root(4), [k], restored),
                        {k: 42},
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "root mismatch"):
                        auth.verify_top(bytes(32), [4], restored)

        packet = codec.pack(b"", [(False, False, 0, bytes(32))] * 9, 0)
        with self.assertRaisesRegex(ValueError, "witness frame"):
            receiver.decode(packet[:-1], False, bytes([4]))

    def test_sparse_positional_hit_costs_more_than_its_mask(self):
        digest = bytes(range(32))
        nodes = [(True, True, 0, digest)] + [
            (False, True, i, digest) for i in range(1, 32)
        ]
        sizes = codec.lengths(b"", nodes)
        self.assertEqual(codec.threshold(nodes), 3)
        self.assertEqual(codec.choose(sizes), 1)
        self.assertLess(sizes[1], sizes[3])


if __name__ == "__main__":
    unittest.main()
