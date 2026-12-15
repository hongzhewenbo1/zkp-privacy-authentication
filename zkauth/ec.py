"""Affine arithmetic on secp256k1.

The group is the one used by Bitcoin and Ethereum (SEC 2, secp256k1): a
prime-order elliptic curve with a 256-bit order. Textbook sigma protocols
built on it need no trusted setup. Scalar multiplication is affine and is
not constant-time; this module is a seminar prototype, not a library to
deploy.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

# SEC 2, section 2.4.1.
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


@dataclass(frozen=True)
class Point:
    x: int | None
    y: int | None

    @property
    def infinity(self) -> bool:
        return self.x is None

    def to_bytes(self) -> bytes:
        if self.infinity:
            return b"\x00"
        assert self.x is not None and self.y is not None
        return b"\x04" + self.x.to_bytes(32, "big") + self.y.to_bytes(32, "big")

    @staticmethod
    def from_bytes(data: bytes) -> "Point":
        if data == b"\x00":
            return INF
        if len(data) != 65 or data[0] != 4:
            raise ValueError("not an uncompressed point")
        x = int.from_bytes(data[1:33], "big")
        y = int.from_bytes(data[33:65], "big")
        point = Point(x, y)
        if not on_curve(point):
            raise ValueError("point is not on secp256k1")
        return point


INF = Point(None, None)
G = Point(GX, GY)


def _inv(value: int) -> int:
    return pow(value % P, P - 2, P)


def on_curve(point: Point) -> bool:
    if point.infinity:
        return True
    assert point.x is not None and point.y is not None
    return (point.y * point.y - (point.x * point.x * point.x + 7)) % P == 0


def add(p: Point, q: Point) -> Point:
    if p.infinity:
        return q
    if q.infinity:
        return p
    assert p.x is not None and p.y is not None and q.x is not None and q.y is not None
    if p.x == q.x and (p.y + q.y) % P == 0:
        return INF
    if p.x == q.x and p.y == q.y:
        lam = (3 * p.x * p.x) * _inv(2 * p.y) % P
    else:
        lam = (q.y - p.y) * _inv((q.x - p.x) % P) % P
    x = (lam * lam - p.x - q.x) % P
    y = (lam * (p.x - x) - p.y) % P
    return Point(x, y)


def neg(point: Point) -> Point:
    if point.infinity:
        return INF
    assert point.y is not None
    return Point(point.x, (-point.y) % P)


def sub(p: Point, q: Point) -> Point:
    return add(p, neg(q))


def _jac_double(x: int, y: int, z: int) -> tuple[int, int, int] | None:
    if y == 0:
        return None
    yy = (y * y) % P
    s = (4 * x * yy) % P
    m = (3 * x * x) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yy * yy) % P
    z3 = (2 * y * z) % P
    return x3, y3, z3


def _jac_add_mixed(
    x1: int, y1: int, z1: int, x2: int, y2: int
) -> tuple[int, int, int] | None:
    """Add a Jacobian point and an affine point. a = 0, as on secp256k1."""
    zz = (z1 * z1) % P
    u2 = (x2 * zz) % P
    s2 = (y2 * z1 * zz) % P
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    if h == 0:
        if r == 0:
            return _jac_double(x1, y1, z1)
        return None
    hh = (h * h) % P
    hhh = (h * hh) % P
    v = (x1 * hh) % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - y1 * hhh) % P
    z3 = (z1 * h) % P
    return x3, y3, z3


def _to_affine(jac: tuple[int, int, int] | None) -> Point:
    if jac is None:
        return INF
    x, y, z = jac
    inv = pow(z, P - 2, P)
    inv2 = (inv * inv) % P
    return Point((x * inv2) % P, (y * inv2 * inv) % P)


def mul(scalar: int, point: Point) -> Point:
    """Double-and-add in Jacobian coordinates, one inversion at the end."""
    k = scalar % N
    if k == 0 or point.infinity:
        return INF
    assert point.x is not None and point.y is not None
    acc: tuple[int, int, int] | None = None
    for bit in bin(k)[2:]:
        if acc is not None:
            acc = _jac_double(*acc)
        if bit == "1":
            if acc is None:
                acc = (point.x, point.y, 1)
            else:
                acc = _jac_add_mixed(*acc, point.x, point.y)
    return _to_affine(acc)


def msm(terms: list[tuple[int, Point]]) -> Point:
    """Small multi-scalar sum. `terms` is a list of (scalar, point)."""
    acc = INF
    for scalar, point in terms:
        acc = add(acc, mul(scalar, point))
    return acc


def hash_to_curve(tag: bytes) -> Point:
    """Try-and-increment hash into the curve. The discrete log is unknown."""
    for counter in range(1024):
        digest = hashlib.sha256(tag + counter.to_bytes(2, "big")).digest()
        x = int.from_bytes(digest, "big") % P
        rhs = (pow(x, 3, P) + 7) % P
        y = pow(rhs, (P + 1) // 4, P)
        if (y * y) % P == rhs:
            return Point(x, y)
    raise RuntimeError("hash-to-curve failed")


# Nothing-up-my-sleeve second generator for Pedersen commitments.
H = hash_to_curve(b"TU-Berlin-S2-Pedersen-H-v1")


def self_check() -> None:
    if not on_curve(G) or not on_curve(H):
        raise RuntimeError("generator is not on the curve")
    if mul(N, G) != INF:
        raise RuntimeError("n*G is not infinity")
    if mul(N + 1, G) != G:
        raise RuntimeError("scalar reduction failed")
    if add(G, neg(G)) != INF:
        raise RuntimeError("negation failed")
    if mul(2, G) != add(G, G):
        raise RuntimeError("doubling failed")
    if H == INF or mul(N, H) != INF:
        raise RuntimeError("Pedersen generator is invalid")


self_check()
