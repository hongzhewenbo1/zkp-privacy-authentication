"""Non-interactive sigma protocols for private authentication.

Three statements are proved, all in the Fiat–Shamir transform of a
Schnorr-style protocol over secp256k1:

* knowledge of a discrete logarithm (login without revealing the key);
* knowledge of a Pedersen opening (the holder holds a committed attribute);
* an 8-bit range proof built from Cramer–Damgård–Schoenmakers OR proofs
  on the bits of ``age - threshold``.

The range proof is linear in the number of bits. It is the right teaching
tool and the wrong production tool: Bulletproofs and zk-SNARKs exist
precisely because this composition does not scale. The report treats it
that way.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

from .ec import G, H, INF, N, Point, add, mul, sub

NBITS = 8


def _challenge(*parts: object) -> int:
    hasher = hashlib.sha256()
    for part in parts:
        if isinstance(part, Point):
            raw = part.to_bytes()
        elif isinstance(part, int):
            raw = part.to_bytes(32, "big")
        elif isinstance(part, str):
            raw = part.encode()
        elif isinstance(part, bytes):
            raw = part
        else:
            raise TypeError(type(part))
        hasher.update(len(raw).to_bytes(4, "big"))
        hasher.update(raw)
    value = int.from_bytes(hasher.digest(), "big") % N
    return value or 1


def _rand() -> int:
    return secrets.randbelow(N - 1) + 1


@dataclass
class SchnorrProof:
    """Proof of knowledge of x such that public_key = x*G."""

    commitment: Point
    challenge: int
    response: int

    def to_bytes(self) -> bytes:
        return self.commitment.to_bytes() + _scalar_bytes(self.challenge) + _scalar_bytes(self.response)


@dataclass
class OrProof:
    """CDS proof that a Pedersen commitment opens to the bit 0 or the bit 1."""

    c0: int
    c1: int
    s0: int
    s1: int

    def to_bytes(self) -> bytes:
        return b"".join(_scalar_bytes(part) for part in (self.c0, self.c1, self.s0, self.s1))


@dataclass
class RangeProof:
    threshold: int
    bit_commitments: list[Point]
    bit_proofs: list[OrProof]
    link: SchnorrProof

    def to_bytes(self) -> bytes:
        raw = _scalar_bytes(self.threshold)
        raw += len(self.bit_commitments).to_bytes(2, "big")
        for point in self.bit_commitments:
            raw += point.to_bytes()
        for proof in self.bit_proofs:
            raw += proof.to_bytes()
        raw += self.link.to_bytes()
        return raw


@dataclass
class Presentation:
    """Selective presentation: reveal `country`, prove age >= threshold."""

    country: str
    threshold: int
    age_commitment: Point
    range_proof: RangeProof
    context: str = "age-gate-v1"
    revealed: dict[str, str] = field(default_factory=dict)

    def to_bytes(self) -> bytes:
        raw = self.context.encode() + b"\x00"
        raw += self.country.encode() + b"\x00"
        raw += _scalar_bytes(self.threshold)
        raw += self.age_commitment.to_bytes()
        raw += self.range_proof.to_bytes()
        return raw


def _scalar_bytes(value: int) -> bytes:
    return (value % N).to_bytes(32, "big")


def keygen() -> tuple[int, Point]:
    secret = _rand()
    return secret, mul(secret, G)


def prove_dl(secret: int, context: str = "login") -> tuple[Point, SchnorrProof]:
    public = mul(secret, G)
    nonce = _rand()
    commitment = mul(nonce, G)
    challenge = _challenge("dl", context, public, commitment)
    response = (nonce + challenge * secret) % N
    return public, SchnorrProof(commitment, challenge, response)


def verify_dl(public: Point, proof: SchnorrProof, context: str = "login") -> bool:
    if public.infinity or proof.commitment.infinity:
        return False
    expect = _challenge("dl", context, public, proof.commitment)
    if expect != proof.challenge:
        return False
    left = mul(proof.response, G)
    right = add(proof.commitment, mul(proof.challenge, public))
    return left == right


def commit(value: int, randomness: int | None = None) -> tuple[Point, int]:
    if randomness is None:
        randomness = _rand()
    point = add(mul(value % N, G), mul(randomness, H))
    return point, randomness


def prove_range(value: int, randomness: int, threshold: int, context: str) -> RangeProof:
    """Prove value >= threshold and value < threshold + 2^NBITS, hiding value."""
    difference = value - threshold
    if difference < 0 or difference >= (1 << NBITS):
        raise ValueError(
            f"value {value} is outside [{threshold}, {threshold + (1 << NBITS) - 1}]"
        )
    bits = [(difference >> i) & 1 for i in range(NBITS)]
    bit_random = [_rand() for _ in bits]
    bit_commitments = [
        add(mul(bit, G), mul(rb, H)) for bit, rb in zip(bits, bit_random)
    ]
    bit_proofs = [
        _prove_bit(bit_commitments[i], bits[i], bit_random[i], context, threshold, i)
        for i in range(NBITS)
    ]
    weighted = INF
    weighted_random = 0
    for i, (point, rb) in enumerate(zip(bit_commitments, bit_random)):
        weight = 1 << i
        weighted = add(weighted, mul(weight, point))
        weighted_random = (weighted_random + weight * rb) % N
    # age_commitment - threshold*G - weighted = rho*H
    rho = (randomness - weighted_random) % N
    age_commitment, _ = commit(value, randomness)
    hidden = sub(sub(age_commitment, mul(threshold, G)), weighted)
    link = _prove_h(hidden, rho, context, threshold, bit_commitments)
    return RangeProof(threshold, bit_commitments, bit_proofs, link)


def verify_range(age_commitment: Point, proof: RangeProof, context: str) -> bool:
    if len(proof.bit_commitments) != NBITS or len(proof.bit_proofs) != NBITS:
        return False
    if age_commitment.infinity:
        return False
    for i, (point, bit_proof) in enumerate(zip(proof.bit_commitments, proof.bit_proofs)):
        if not _verify_bit(point, bit_proof, context, proof.threshold, i):
            return False
    weighted = INF
    for i, point in enumerate(proof.bit_commitments):
        weighted = add(weighted, mul(1 << i, point))
    hidden = sub(sub(age_commitment, mul(proof.threshold, G)), weighted)
    return _verify_h(hidden, proof.link, context, proof.threshold, proof.bit_commitments)


def _prove_bit(
    commitment: Point, bit: int, randomness: int, context: str, threshold: int, index: int
) -> OrProof:
    """CDS OR: commitment opens to 0 or to 1 under base (G, H)."""
    y0 = commitment
    y1 = sub(commitment, G)
    simulated = 1 - bit
    c_sim = _rand()
    s_sim = _rand()
    y_sim = y0 if simulated == 0 else y1
    t_sim = sub(mul(s_sim, H), mul(c_sim, y_sim))
    nonce = _rand()
    t_real = mul(nonce, H)
    t0, t1 = (t_real, t_sim) if bit == 0 else (t_sim, t_real)
    challenge = _challenge("bit", context, threshold, index, commitment, t0, t1)
    c_real = (challenge - c_sim) % N
    s_real = (nonce + c_real * randomness) % N
    if bit == 0:
        return OrProof(c_real, c_sim, s_real, s_sim)
    return OrProof(c_sim, c_real, s_sim, s_real)


def _verify_bit(commitment: Point, proof: OrProof, context: str, threshold: int, index: int) -> bool:
    y0 = commitment
    y1 = sub(commitment, G)
    t0 = sub(mul(proof.s0, H), mul(proof.c0, y0))
    t1 = sub(mul(proof.s1, H), mul(proof.c1, y1))
    challenge = _challenge("bit", context, threshold, index, commitment, t0, t1)
    return (proof.c0 + proof.c1) % N == challenge


def _prove_h(target: Point, rho: int, context: str, threshold: int, bits: list[Point]) -> SchnorrProof:
    nonce = _rand()
    commitment = mul(nonce, H)
    challenge = _challenge("link", context, threshold, target, commitment, *bits)
    response = (nonce + challenge * rho) % N
    return SchnorrProof(commitment, challenge, response)


def _verify_h(
    target: Point, proof: SchnorrProof, context: str, threshold: int, bits: list[Point]
) -> bool:
    expect = _challenge("link", context, threshold, target, proof.commitment, *bits)
    if expect != proof.challenge:
        return False
    left = mul(proof.response, H)
    right = add(proof.commitment, mul(proof.challenge, target))
    return left == right


def present(
    age: int,
    country: str,
    threshold: int = 18,
    context: str = "age-gate-v1",
) -> tuple[Presentation, int]:
    """Return a presentation and the commitment randomness (kept by the holder)."""
    randomness = _rand()
    age_commitment, randomness = commit(age, randomness)
    proof = prove_range(age, randomness, threshold, context)
    shown = Presentation(
        country=country,
        threshold=threshold,
        age_commitment=age_commitment,
        range_proof=proof,
        context=context,
        revealed={"country": country},
    )
    return shown, randomness


def verify_presentation(shown: Presentation) -> bool:
    if shown.revealed.get("country") != shown.country:
        return False
    if shown.range_proof.threshold != shown.threshold:
        return False
    return verify_range(shown.age_commitment, shown.range_proof, shown.context)
