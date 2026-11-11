import unittest
from tls.profiles import PROFILES, get_profile, resolve_profile
from tls.validation import validate_handshake

class ProfileTests(unittest.TestCase):
    def test_four_profiles_exist(self):
        self.assertEqual(set(PROFILES), {"C1", "C2", "C3", "C4"})

    def test_direct_profiles_do_not_expect_hrr(self):
        self.assertFalse(get_profile("C1")["expected_hrr"])
        self.assertFalse(get_profile("C3")["expected_hrr"])

    def test_forced_profiles_expect_hrr(self):
        self.assertTrue(get_profile("C2")["expected_hrr"])
        self.assertTrue(get_profile("C4")["expected_hrr"])

    def test_resolve_from_fields(self):
        pid, profile = resolve_profile({
            "key_exchange": "X25519",
            "handshake_mode": "direct"
        })
        self.assertEqual(pid, "C1")
        self.assertEqual(profile["expected_group"], "x25519")

    def test_validation_fails_closed_without_evidence(self):
        result = validate_handshake(
            get_profile("C1"), "", "", 0, True, True
        )
        self.assertFalse(result["validation_passed"])

if __name__ == "__main__":
    unittest.main()
