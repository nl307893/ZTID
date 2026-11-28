import unittest

from app.auth.password import hash_password, verify_password
from app.auth.password_policy import password_policy_error


class PasswordPolicyTestCase(unittest.TestCase):
    def test_password_minimum_depends_on_mfa(self):
        self.assertIsNotNone(password_policy_error("a" * 14))
        self.assertIsNone(password_policy_error("a" * 15))
        self.assertIsNotNone(password_policy_error("a" * 7, mfa_enabled=True))
        self.assertIsNone(password_policy_error("a" * 8, mfa_enabled=True))

    def test_rejects_blocklisted_password_case_insensitively(self):
        self.assertIsNotNone(password_policy_error("PasswordPassword"))

    def test_accepts_long_unicode_password_with_spaces_without_truncating(self):
        password = "  Pässwörd 🔐 " * 8
        self.assertGreaterEqual(len(password), 64)
        self.assertIsNone(password_policy_error(password))

        password_hash = hash_password(password)
        self.assertTrue(verify_password(password, password_hash))
        self.assertFalse(verify_password(password.strip(), password_hash))


if __name__ == "__main__":
    unittest.main()
