"""Shamir over GF(2^8): field arithmetic, reconstruction, and secrecy below threshold."""

import itertools
import secrets
import unittest

from huddlekey import shamir
from huddlekey.shamir import _eval, combine, gf_div, gf_mul, split


class Field(unittest.TestCase):
    def test_known_products_from_fips_197(self):
        # FIPS-197 section 4.2: {57} x {83} = {c1}, {57} x {13} = {fe}
        self.assertEqual(gf_mul(0x57, 0x83), 0xC1)
        self.assertEqual(gf_mul(0x57, 0x13), 0xFE)

    def test_every_nonzero_element_has_an_inverse(self):
        for a in range(1, 256):
            self.assertEqual(gf_mul(a, gf_div(1, a)), 1, a)

    def test_tables_cover_the_group(self):
        self.assertEqual(sorted(shamir.EXP[:255]), list(range(1, 256)))

    def test_commutative_and_distributive_exhaustive(self):
        for a in range(256):
            for b in range(256):
                self.assertEqual(gf_mul(a, b), gf_mul(b, a))
        for a, b, c in [(secrets.randbelow(256), secrets.randbelow(256), secrets.randbelow(256))
                        for _ in range(2000)]:
            self.assertEqual(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c))
            self.assertEqual(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)))

    def test_divide_by_zero(self):
        with self.assertRaises(ZeroDivisionError):
            gf_div(5, 0)


class SplitCombine(unittest.TestCase):
    def test_every_quorum_subset_reconstructs(self):
        for t, n in [(2, 2), (2, 3), (3, 5), (4, 5), (5, 8)]:
            secret = secrets.token_bytes(32)
            shares = split(secret, t, n)
            for k in range(t, n + 1):
                for subset in itertools.combinations(shares, k):
                    self.assertEqual(combine(list(subset)), secret, (t, n, k))

    def test_fewer_than_t_shares_give_a_different_value(self):
        secret = secrets.token_bytes(32)
        shares = split(secret, 3, 5)
        for subset in itertools.combinations(shares, 2):
            self.assertNotEqual(combine(list(subset)), secret)

    def test_splits_are_randomized(self):
        s = secrets.token_bytes(32)
        self.assertNotEqual(split(s, 3, 5), split(s, 3, 5))

    def test_perfect_secrecy_t2_one_share(self):
        """For t=2, one share's byte takes every value equally often whatever the
        secret is, so it says nothing about the secret (exhaustive over a1)."""
        for x in range(1, 6):
            for s in range(256):
                ys = sorted(_eval([s, a1], x) for a1 in range(256))
                self.assertEqual(ys, list(range(256)), (x, s))

    def test_perfect_secrecy_t3_two_shares(self):
        """For t=3, the pair (f(1), f(2)) is a bijection of (a1, a2) for any secret,
        so two shares are uniform and independent of the secret (exhaustive)."""
        for s in (0x00, 0x5A, 0xFF):
            pairs = {(_eval([s, a1, a2], 1), _eval([s, a1, a2], 2))
                     for a1 in range(256) for a2 in range(256)}
            self.assertEqual(len(pairs), 65536, s)

    def test_input_validation(self):
        for t, n in [(1, 5), (6, 5), (2, 256), (0, 0)]:
            with self.assertRaises(ValueError):
                split(b"k", t, n)
        with self.assertRaises(ValueError):
            split(b"", 2, 3)
        sh = split(b"secret-bytes", 2, 3)
        with self.assertRaises(ValueError):
            combine([sh[0], sh[0]])
        with self.assertRaises(ValueError):
            combine([sh[0], (sh[1][0], sh[1][1][:-1])])
        with self.assertRaises(ValueError):
            combine([sh[0], (0, sh[1][1])])
        with self.assertRaises(ValueError):
            combine([sh[0]])


if __name__ == "__main__":
    unittest.main()
