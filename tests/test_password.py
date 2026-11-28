import unittest

from app.auth.password import hash_password, verify_password


class PasswordHashTestCase(unittest.TestCase):
    def test_hash_password_uses_argon2_and_verifies_password(self):
        password = "correct-password"
        password_hash = hash_password(password)

        self.assertTrue(password_hash.startswith("$argon2id$"))
        self.assertTrue(verify_password(password, password_hash))
        self.assertFalse(verify_password("wrong-password", password_hash))


if __name__ == "__main__":
    unittest.main()
