"""Shamir secret sharing over GF(2^8), one independent polynomial per secret byte.

Field: GF(2^8) with the AES reduction polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
Addition is XOR. Multiplication uses log/exp tables built from the generator 0x03.

split(secret, t, n) picks, for every byte s of the secret, a random polynomial
f(x) = s + a1*x + ... + a(t-1)*x^(t-1) and hands custodian i the bytes f(i) for
i = 1..n. combine() runs Lagrange interpolation at x = 0.

Any t shares give the secret. Any t-1 shares are consistent with every possible
secret, so they carry no information about it (tests check this exhaustively
for small cases). This module does no integrity checking: a wrong share gives a
wrong secret without complaint. Integrity is the job of hufu.py (commitments
plus a key check value).

Table lookups are not constant time. In pure Python nothing is, and the split
and combine run once per unseal on custodian-held data, not on request input.
"""

from __future__ import annotations

import secrets

_POLY = 0x11B
EXP = [0] * 510
LOG = [0] * 256


def _build_tables() -> None:
    x = 1
    for i in range(255):
        EXP[i] = x
        LOG[x] = i
        # multiply by the generator 0x03: x*2 xor x, reduced
        x2 = x << 1
        if x2 & 0x100:
            x2 ^= _POLY
        x = x2 ^ x
    for i in range(255, 510):
        EXP[i] = EXP[i - 255]


_build_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("division by zero in GF(2^8)")
    if a == 0:
        return 0
    return EXP[(LOG[a] - LOG[b]) % 255]


def _eval(coeffs: list[int], x: int) -> int:
    """Horner's rule. coeffs[0] is the constant term."""
    y = 0
    for c in reversed(coeffs):
        y = gf_mul(y, x) ^ c
    return y


def split(secret: bytes, t: int, n: int) -> list[tuple[int, bytes]]:
    """Return n shares (x, y) with x = 1..n. Any t of them recover `secret`."""
    if not 2 <= t <= n <= 255:
        raise ValueError(f"need 2 <= t <= n <= 255, got t={t} n={n}")
    if not secret:
        raise ValueError("empty secret")
    ys = [bytearray(len(secret)) for _ in range(n)]
    for pos, s in enumerate(secret):
        coeffs = [s] + list(secrets.token_bytes(t - 1))
        for i in range(n):
            ys[i][pos] = _eval(coeffs, i + 1)
        coeffs[:] = [0] * len(coeffs)
    return [(i + 1, bytes(ys[i])) for i in range(n)]


def combine(shares: list[tuple[int, bytes]]) -> bytes:
    """Lagrange interpolation at x = 0. Caller decides how many shares are enough;
    with fewer than t shares this returns a value unrelated to the secret."""
    if len(shares) < 2:
        raise ValueError("need at least two shares")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share x coordinate")
    if any(not 1 <= x <= 255 for x in xs):
        raise ValueError("share x coordinate out of range")
    length = len(shares[0][1])
    if any(len(y) != length for _, y in shares):
        raise ValueError("shares have different lengths")
    # Lagrange basis at 0: l_i = prod_{j != i} x_j / (x_j - x_i); minus is XOR here.
    basis = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = gf_mul(num, xj)
                den = gf_mul(den, xj ^ xi)
        basis.append(gf_div(num, den))
    out = bytearray(length)
    for (_, y), li in zip(shares, basis):
        for pos in range(length):
            out[pos] ^= gf_mul(y[pos], li)
    return bytes(out)
