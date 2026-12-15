"""Command line for the zero-knowledge authentication prototype."""

from __future__ import annotations

import argparse
import json

from .bench import write
from .sigma import keygen, present, prove_dl, verify_dl, verify_presentation


def _demo() -> None:
    secret, public = keygen()
    _public, proof = prove_dl(secret, "seminar-login")
    print("Schnorr login accepted:" , verify_dl(public, proof, "seminar-login"))
    shown, _randomness = present(age=24, country="DE", threshold=18)
    print("Selective presentation accepted:", verify_presentation(shown))
    print("Revealed attributes:", json.dumps(shown.revealed))
    print("Age is not a field of the presentation.")
    print(f"Presentation size: {len(shown.to_bytes())} bytes")
    print(f"Disclosed payload: {len(shown.country.encode())} bytes (country code)")
    try:
        present(age=16, country="DE", threshold=18)
    except ValueError as exc:
        print("Under-age presentation refused:", exc)


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-knowledge authentication prototype")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run a login and an age-threshold presentation")
    sub.add_parser("bench", help="write report/generated/numbers.tex")
    present_cmd = sub.add_parser("present", help="build one selective presentation")
    present_cmd.add_argument("--age", type=int, required=True)
    present_cmd.add_argument("--country", default="DE")
    present_cmd.add_argument("--threshold", type=int, default=18)
    args = parser.parse_args()
    if args.cmd == "demo":
        _demo()
    elif args.cmd == "bench":
        write()
    else:
        try:
            shown, _randomness = present(args.age, args.country, args.threshold)
        except ValueError as exc:
            # The holder cannot build a proof for a false statement.
            print(
                json.dumps(
                    {
                        "accepted": False,
                        "threshold": args.threshold,
                        "reason": f"no proof possible: {exc}",
                    },
                    indent=2,
                )
            )
            raise SystemExit(1)
        ok = verify_presentation(shown)
        print(
            json.dumps(
                {
                    "accepted": ok,
                    "revealed": shown.revealed,
                    "threshold": shown.threshold,
                    "proof_bytes": len(shown.to_bytes()),
                    "disclosed_bytes": len(shown.country.encode()),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
