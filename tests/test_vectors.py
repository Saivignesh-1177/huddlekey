"""Known-answer tests: NIST FF1 samples and AES-256-GCM vectors."""

import math
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import huddlekey
from huddlekey.ff1 import FF1, FF1Error

K128 = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
K192 = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F")
K256 = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94")
T_NONE = b""
T_10 = bytes.fromhex("39383736353433323130")
T_11 = bytes.fromhex("3737373770717273373737")

# NIST CSRC "FF1samples" (Samples 1-9), SP 800-38G examples.
FF1_SAMPLES = [
    (1, K128, 10, T_NONE, "0123456789", "2433477484"),
    (2, K128, 10, T_10, "0123456789", "6124200773"),
    (3, K128, 36, T_11, "0123456789abcdefghi", "a9tv40mll9kdu509eum"),
    (4, K192, 10, T_NONE, "0123456789", "2830668132"),
    (5, K192, 10, T_10, "0123456789", "2496655549"),
    (6, K192, 36, T_11, "0123456789abcdefghi", "xbj3kv35jrawxv32ysr"),
    (7, K256, 10, T_NONE, "0123456789", "6657667009"),
    (8, K256, 10, T_10, "0123456789", "1001623463"),
    (9, K256, 36, T_11, "0123456789abcdefghi", "xs8a0azh2avyalyzuwd"),
]

# McGrew and Viega GCM spec, AES-256 test cases 13-16.
GCM_K15 = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
GCM_IV15 = bytes.fromhex("cafebabefacedbaddecaf888")
GCM_P15 = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
GCM_C15 = bytes.fromhex(
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad")
GCM_CASES = [
    (13, bytes(32), bytes(12), b"", None, b"", "530f8afbc74536b9a963b4f1c4cb738b"),
    (14, bytes(32), bytes(12), bytes(16), None, bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
     "d0d1c8a799996bf0265b98b5d48ab919"),
    (15, GCM_K15, GCM_IV15, GCM_P15, None, GCM_C15, "b094dac5d93471bdec1a502270e3cc6c"),
    (16, GCM_K15, GCM_IV15, GCM_P15[:60], bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
     GCM_C15[:60], "76fc6ece0f4e1768cddf8853bb2d551b"),
]


class FF1Vectors(unittest.TestCase):
    def test_nist_samples_encrypt_and_decrypt(self):
        for n, key, radix, tweak, pt, ct in FF1_SAMPLES:
            with self.subTest(sample=n):
                f = FF1(key, radix)
                self.assertEqual(f.encrypt(pt, tweak), ct)
                self.assertEqual(f.decrypt(ct, tweak), pt)

    def test_integer_b_matches_float_formula(self):
        # Rev 1 forbids floating point; check our integer b against the Rev 0 formula.
        for radix in (2, 10, 16, 26, 36):
            for v in range(1, 60):
                b_int = ((radix**v - 1).bit_length() + 7) // 8
                b_flt = math.ceil(math.ceil(v * math.log2(radix)) / 8)
                self.assertEqual(b_int, b_flt, (radix, v))

    def test_domain_floor(self):
        f = FF1(K256, 10)
        with self.assertRaises(FF1Error):
            f.encrypt("12345")  # 10^5 < 10^6
        self.assertEqual(len(f.encrypt("123456")), 6)  # 10^6 is the floor

    def test_rejects_bad_input(self):
        with self.assertRaises(FF1Error):
            FF1(K256, 10).encrypt("41111111111111x1")
        with self.assertRaises(FF1Error):
            FF1(b"short", 10)

    def test_no_ff3_anywhere(self):
        import pkgutil
        names = [m.name for m in pkgutil.iter_modules(huddlekey.__path__)]
        self.assertFalse(any("ff3" in n for n in names))


class AESGCMVectors(unittest.TestCase):
    def test_gcm_spec_aes256(self):
        for n, key, iv, pt, aad, ct, tag in GCM_CASES:
            with self.subTest(case=n):
                out = AESGCM(key).encrypt(iv, pt, aad)
                self.assertEqual(out, ct + bytes.fromhex(tag))
                self.assertEqual(AESGCM(key).decrypt(iv, out, aad), pt)


if __name__ == "__main__":
    unittest.main()
