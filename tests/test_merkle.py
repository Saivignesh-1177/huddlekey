import hashlib
import unittest

from huddlekey import merkle as m


def leaves(n):
    return [m.leaf_hash(i.to_bytes(4, "big")) for i in range(n)]


class MerkleTests(unittest.TestCase):
    def test_empty_root_is_sha256_of_empty_string(self):
        self.assertEqual(m.root([]), hashlib.sha256(b"").digest())

    def test_frontier_matches_recursive_root(self):
        L = leaves(70)
        f = m.Frontier()
        for i, lh in enumerate(L, 1):
            f.append(lh)
            self.assertEqual(f.root(), m.root(L[:i]))

    def test_inclusion_all_positions(self):
        L = leaves(33)
        for n in range(1, 34):
            r = m.root(L[:n])
            for i in range(n):
                p = m.inclusion_proof(i, L[:n])
                self.assertTrue(m.verify_inclusion(i, n, L[i], p, r))

    def test_inclusion_rejects_wrong_inputs(self):
        L = leaves(13)
        r = m.root(L)
        p = m.inclusion_proof(5, L)
        self.assertFalse(m.verify_inclusion(5, 13, L[6], p, r))
        self.assertFalse(m.verify_inclusion(6, 13, L[5], p, r))
        self.assertFalse(m.verify_inclusion(5, 13, L[5], p, m.root(L[:12])))
        self.assertFalse(m.verify_inclusion(5, 13, L[5], p[:-1], r))
        self.assertFalse(m.verify_inclusion(13, 13, L[5], p, r))

    def test_consistency_all_pairs(self):
        L = leaves(33)
        for n in range(1, 34):
            for k in range(1, n + 1):
                p = m.consistency_proof(k, L[:n])
                self.assertTrue(m.verify_consistency(k, n, m.root(L[:k]), m.root(L[:n]), p), (k, n))

    def test_consistency_detects_rewritten_history(self):
        L = leaves(20)
        old_root = m.root(L[:9])
        L2 = list(L)
        L2[4] = m.leaf_hash(b"rewritten")
        p = m.consistency_proof(9, L2)
        self.assertFalse(m.verify_consistency(9, 20, old_root, m.root(L2), p))


if __name__ == "__main__":
    unittest.main()
