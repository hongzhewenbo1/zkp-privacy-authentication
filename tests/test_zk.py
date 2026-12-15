import unittest

from zkauth.ec import G, H, INF, N, add, mul, on_curve
from zkauth.sigma import (
    keygen,
    present,
    prove_dl,
    verify_dl,
    verify_presentation,
)


class CurveTests(unittest.TestCase):
    def test_group_law(self):
        self.assertTrue(on_curve(G))
        self.assertTrue(on_curve(H))
        self.assertEqual(mul(N, G), INF)
        self.assertEqual(mul(N + 1, G), G)
        self.assertEqual(mul(5, G), add(mul(2, G), mul(3, G)))
        self.assertNotEqual(H, G)


class ProtocolTests(unittest.TestCase):
    def test_schnorr_accepts_owner_and_rejects_tampering(self):
        secret, public = keygen()
        issued, proof = prove_dl(secret, "ctx")
        self.assertEqual(issued, public)
        self.assertTrue(verify_dl(public, proof, "ctx"))
        self.assertFalse(verify_dl(public, proof, "other-context"))
        proof.response = (proof.response + 1) % N
        self.assertFalse(verify_dl(public, proof, "ctx"))

    def test_selective_presentation_hides_age(self):
        shown, _randomness = present(24, "DE", 18)
        self.assertTrue(verify_presentation(shown))
        self.assertEqual(shown.revealed, {"country": "DE"})
        self.assertNotIn("age", shown.__dict__)
        self.assertIn(b"DE", shown.to_bytes())

    def test_same_age_is_not_linkable_by_byte_equality(self):
        first, _ = present(24, "DE", 18)
        second, _ = present(24, "DE", 18)
        self.assertTrue(verify_presentation(first))
        self.assertTrue(verify_presentation(second))
        self.assertNotEqual(first.to_bytes(), second.to_bytes())

    def test_boundary_ages(self):
        for age in (18, 24, 273):
            shown, _ = present(age, "DE", 18)
            self.assertTrue(verify_presentation(shown), age)
        for age in (17, 274):
            with self.assertRaises(ValueError):
                present(age, "DE", 18)

    def test_tampered_range_proof_is_rejected(self):
        shown, _ = present(30, "FR", 18)
        shown.range_proof.bit_proofs[0].s0 = (shown.range_proof.bit_proofs[0].s0 + 1) % N
        self.assertFalse(verify_presentation(shown))

    def test_swapped_country_still_proves_only_the_predicate(self):
        shown, _ = present(40, "DE", 18)
        shown.country = "US"
        shown.revealed["country"] = "US"
        # The country is disclosed in the clear. Changing it does not break
        # the age proof, and it also does not create an issuer signature.
        # The prototype therefore still accepts: binding the country to an
        # issuer signature is future work, and the report says so.
        self.assertTrue(verify_presentation(shown))


if __name__ == "__main__":
    unittest.main()
