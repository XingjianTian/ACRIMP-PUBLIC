import random
import unittest

from screening.daily_binding.auth import (
    State, apply_patch, decode_page, encode_page, lookup_page, make_patch,
    verify_page, verify_points, verify_top,
)


def address(prefix, tail):
    return bytes([prefix]) + tail.to_bytes(19, 'big')


class TestBindingAuthentication(unittest.TestCase):
    def setUp(self):
        self.keys = [address(56, x) for x in (25, 27, 33, 77, 99)]
        self.state = State({k: i + 1 for i, k in enumerate(self.keys)})

    def test_multiproof_ranges_updates(self):
        randomizer = random.Random(15)
        for _ in range(100):
            ks = self.keys[1:2] + [address(56, randomizer.randrange(110)) for _ in range(6)]
            ps = [56, 15] + list(range(22, randomizer.randrange(23, 40)))
            roots = verify_top(self.state.root, ps, self.state.top_proof(ps))
            result = verify_points(56, roots[56], ks, self.state.point_proof(56, ks))
            self.assertEqual(result, lookup_page(self.state.page(56), ks))
        empty_keys = [address(15, 9)]
        self.assertEqual(verify_points(15, roots[15], empty_keys,
                                       self.state.point_proof(15, empty_keys)), {empty_keys[0]: 0})

    def test_patch_rejects_partial_transfer(self):
        target = address(56, 86)
        old = self.state.page(56)
        oldroot = self.state.root
        oldproof = self.state.top_proof([56])
        self.state.update([(self.keys[0], 0), (target, 1)])
        new = self.state.page(56)
        expected = self.state.shard_root(56)
        patch = make_patch(old, new)
        updated = apply_patch(old, patch)
        self.assertEqual(updated, new)
        self.assertEqual(verify_page(56, expected, updated)[target], 1)
        # Strip delete entry (smaller key); structurally valid, cryptographically wrong.
        partial = patch[:1] + patch[1 + 20 + patch[0]:]
        with self.assertRaises(ValueError):
            verify_page(56, expected, apply_patch(old, partial))
        with self.assertRaises(ValueError):
            verify_top(self.state.root, [56], oldproof)
        self.assertNotEqual(oldroot, self.state.root)

    def test_malformed_and_false_absence(self):
        root = self.state.shard_root(56)
        proof = self.state.point_proof(56, [self.keys[0], self.keys[4]])
        with self.assertRaises(ValueError):
            verify_points(56, root, [self.keys[2]], proof)
        for invalid in (proof[:-1], proof + b'x', proof[:34] + b'\xff' + proof[35:]):
            with self.assertRaises(ValueError):
                verify_points(56, root, [self.keys[0], self.keys[4]], invalid)
        bad = encode_page({address(66, 1): 17})
        with self.assertRaises(ValueError):
            verify_page(56, root, bad)
        with self.assertRaises(ValueError):
            decode_page(b'\x02' + self.keys[0] + b'\x00\x01')
        with self.assertRaises(ValueError):
            self.state.update([(self.keys[0], 1 << 256)])

    def test_page_width_change_and_top_branch_rebuild(self):
        snapshot = self.state.page(56)
        high_key = address(56, 11)
        other_key = address(2, 99)
        self.state.update([(high_key, (1 << 255) + 1), (other_key, 377)])
        changed = self.state.page(56)
        self.assertEqual(changed[0], 32)
        self.assertEqual(apply_patch(snapshot, make_patch(snapshot, changed)), changed)
        rebuilt = State({**decode_page(changed), other_key: 377})
        self.assertEqual(rebuilt.root, self.state.root)
        self.state.update([(high_key, 0), (other_key, 0)])
        self.assertEqual(snapshot, self.state.page(56))

if __name__ == '__main__':
    unittest.main()
