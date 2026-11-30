import unittest
from unittest.mock import Mock, patch

from app import create_app


class LoginRateLimitTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "INIT_DB": False,
                "RATELIMIT_STORAGE_URI": "memory://",
            }
        )
        self.client = self.app.test_client()
        self.session = Mock()
        self.session.scalar.return_value = None
        self.database_patch = patch(
            "app.api.auth.get_session",
            return_value=self.session,
        )
        self.database_patch.start()

    def tearDown(self):
        self.database_patch.stop()

    def _login(self, email):
        return self.client.post(
            "/api/auth/login",
            json={"email": email, "password": "wrong-password"},
        )

    def test_failed_login_attempts_are_limited_by_account_and_ip(self):
        for attempt in range(10):
            email = "victim@example.com" if attempt % 2 == 0 else "VICTIM@example.com"
            self.assertEqual(self._login(email).status_code, 401)

        self.assertEqual(self._login("victim@example.com").status_code, 429)
        self.assertEqual(self._login("another@example.com").status_code, 401)

        for attempt in range(9):
            self.assertEqual(
                self._login(f"account-{attempt}@example.com").status_code,
                401,
            )

        self.assertEqual(self._login("last@example.com").status_code, 429)


if __name__ == "__main__":
    unittest.main()
