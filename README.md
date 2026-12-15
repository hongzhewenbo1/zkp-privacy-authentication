# Zero-Knowledge Proofs for Privacy-Preserving Authentication

How can a website check that a user is **at least 18** without learning their date of birth? This seminar project compares authentication architectures and privacy techniques, and builds a small zero-knowledge prototype that proves an age predicate while revealing only a country code.

> Seminar project at TU Berlin (2025), written alone. The code and the report were reorganised and cleaned up in 2026, which is why the commit history starts then.

📄 Full report (10 pages): [final-report.pdf](final-report.pdf)

## What the report covers

- A taxonomy of authentication systems: centralized, federated, user-centric and self-sovereign.
- Three privacy techniques that are often confused: pairwise pseudonyms, salted selective disclosure (e.g. SD-JWT, RFC 9901) and zero-knowledge predicates.
- Where zero knowledge fits into federated login and digital wallets.
- A feasibility estimate in time, bytes and cost, and the open research gaps.

## The prototype

Pure Python on the **secp256k1** curve, no third-party dependencies:

- **Schnorr login**: proves knowledge of a secret key without revealing it.
- **Pedersen commitment** to the age.
- **Selective presentation**: reveals the country code and proves `age ≥ 18` with eight Cramer–Damgård–Schoenmakers bit proofs and one linking Schnorr proof. The age itself is not part of the presentation.

Measured with CPython 3.13, median of 11 runs:

| | Build | Verify | Size | Disclosed |
|---|---|---|---|---|
| Plaintext credential | 0.002 ms | 0.0001 ms | 44 bytes | 44 bytes (everything) |
| Schnorr login | 4.50 ms | 3.72 ms | 194 bytes | 0 bytes |
| Selective presentation | 82.53 ms | 68.07 ms | 1,819 bytes | 2 bytes (country code) |

Verifying costs about as much as proving, as expected for a sigma protocol (unlike a zk-SNARK).

**Known limitation**: the country code is not bound by an issuer signature, so swapping it does not invalidate the age proof. The report discusses this gap.

## Run it

Python 3.10 or newer, standard library only.

```bash
python3 -m unittest discover -s tests -v      # 7 tests
python3 -m zkauth demo                        # login + age presentation
python3 -m zkauth present --age 24 --country DE
python3 -m zkauth present --age 16            # refused: no proof can be built
python3 -m zkauth bench                       # rewrites report/generated/numbers.tex
make report                                   # rebuilds final-report.pdf (needs LaTeX)
```

## Layout

| Path | Content |
|---|---|
| `zkauth/ec.py` | secp256k1 arithmetic |
| `zkauth/sigma.py` | Schnorr proofs, Pedersen commitments, bit proofs, selective presentation |
| `zkauth/bench.py` | Benchmark that feeds the numbers into the report |
| `tests/` | Unit tests, including tampered proofs |
| `report/` | LaTeX source of the report |

This is a teaching prototype, not audited cryptography. Do not use it in production.
