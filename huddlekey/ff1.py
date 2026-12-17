"""FF1 format-preserving encryption (NIST SP 800-38G, Rev 1 draft rules).

Written from the spec and checked against the nine NIST FF1 sample vectors
(tests/test_ff1.py). Integer-only arithmetic: the byte length b is derived from
the bit length of radix**v - 1 instead of a floating-point log, which is what
Rev 1 asks for.

FF3 and FF3-1 are deliberately not implemented. FF3 is broken and the Rev 1
draft no longer specifies FF3-1.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
MIN_DOMAIN = 1_000_000  # Rev 1 draft: radix**minlen >= 10**6
MAX_LEN = 2**32


class FF1Error(ValueError):
    pass


def _num(digits: list[int], radix: int) -> int:
    x = 0
    for d in digits:
        x = x * radix + d
    return x


def _str(x: int, radix: int, m: int) -> list[int]:
    out = [0] * m
    for i in range(m - 1, -1, -1):
        x, out[i] = divmod(x, radix)
    if x:
        raise FF1Error("value does not fit in m digits")
    return out


class FF1:
    """FF1 over an AES key (16, 24 or 32 bytes)."""

    def __init__(self, key: bytes, radix: int = 10, enforce_domain: bool = True):
        if len(key) not in (16, 24, 32):
            raise FF1Error("AES key must be 16, 24 or 32 bytes")
        if not 2 <= radix <= len(ALPHABET):
            raise FF1Error(f"radix must be 2..{len(ALPHABET)}")
        self._ecb = Cipher(algorithms.AES(key), modes.ECB())
        self.radix = radix
        self.enforce_domain = enforce_domain

    # --- primitives -------------------------------------------------------
    def _prf(self, data: bytes) -> bytes:
        # CBC-MAC with a zero IV: last block of AES-CBC over the input.
        enc = self._ecb.encryptor()
        y = bytes(16)
        for i in range(0, len(data), 16):
            block = bytes(a ^ b for a, b in zip(y, data[i : i + 16]))
            y = enc.update(block)
        return y

    def _ciph(self, block: bytes) -> bytes:
        return self._ecb.encryptor().update(block)

    def _check(self, n: int, tweak: bytes) -> None:
        if n < 2 or n >= MAX_LEN:
            raise FF1Error("input length out of range")
        if self.enforce_domain and self.radix**n < MIN_DOMAIN:
            raise FF1Error(
                f"domain radix^n = {self.radix}^{n} is below {MIN_DOMAIN}; "
                "small domains are attackable, use a random vault token instead"
            )
        if len(tweak) >= MAX_LEN:
            raise FF1Error("tweak too long")

    def _round_y(self, P: bytes, tweak: bytes, i: int, x: int, b: int, d: int) -> int:
        t = len(tweak)
        Q = tweak + bytes((-t - b - 1) % 16) + bytes([i]) + x.to_bytes(b, "big")
        R = self._prf(P + Q)
        S = bytearray(R)
        j = 1
        while len(S) < d:
            S += self._ciph(bytes(a ^ c for a, c in zip(R, j.to_bytes(16, "big"))))
            j += 1
        return int.from_bytes(bytes(S[:d]), "big")

    def _setup(self, n: int, tweak: bytes):
        u = n // 2
        v = n - u
        b = ((self.radix**v - 1).bit_length() + 7) // 8
        d = 4 * ((b + 3) // 4) + 4
        P = (
            bytes([1, 2, 1])
            + self.radix.to_bytes(3, "big")
            + bytes([10, u % 256])
            + n.to_bytes(4, "big")
            + len(tweak).to_bytes(4, "big")
        )
        return u, v, b, d, P

    # --- digit-list API ---------------------------------------------------
    def encrypt_digits(self, X: list[int], tweak: bytes = b"") -> list[int]:
        n = len(X)
        self._check(n, tweak)
        u, v, b, d, P = self._setup(n, tweak)
        A, B = X[:u], X[u:]
        for i in range(10):
            y = self._round_y(P, tweak, i, _num(B, self.radix), b, d)
            m = u if i % 2 == 0 else v
            c = (_num(A, self.radix) + y) % (self.radix**m)
            A, B = B, _str(c, self.radix, m)
        return A + B

    def decrypt_digits(self, X: list[int], tweak: bytes = b"") -> list[int]:
        n = len(X)
        self._check(n, tweak)
        u, v, b, d, P = self._setup(n, tweak)
        A, B = X[:u], X[u:]
        for i in range(9, -1, -1):
            y = self._round_y(P, tweak, i, _num(A, self.radix), b, d)
            m = u if i % 2 == 0 else v
            c = (_num(B, self.radix) - y) % (self.radix**m)
            B, A = A, _str(c, self.radix, m)
        return A + B

    # --- string API -------------------------------------------------------
    def _to_digits(self, s: str) -> list[int]:
        alpha = ALPHABET[: self.radix]
        try:
            return [alpha.index(ch) for ch in s.lower()]
        except ValueError:
            raise FF1Error(f"input has characters outside radix {self.radix}") from None

    def encrypt(self, s: str, tweak: bytes = b"") -> str:
        return "".join(ALPHABET[x] for x in self.encrypt_digits(self._to_digits(s), tweak))

    def decrypt(self, s: str, tweak: bytes = b"") -> str:
        return "".join(ALPHABET[x] for x in self.decrypt_digits(self._to_digits(s), tweak))
