import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

import jwt

from app import create_app
from app.auth.mfa import hash_auth_value


class AuthSecurityTestCase(unittest.TestCase):
    def setUp(self):
        self.secret_key = "test-secret-key-for-auth-tests-32bytes"
        self.app = create_app(
            {
                "TESTING": True,
                "INIT_DB": False,
                "SECRET_KEY": self.secret_key,
                "TOTP_ENCRYPTION_KEY": "test-totp-encryption-key",
                "FRONTEND_URL": "http://frontend.test",
                "RATELIMIT_STORAGE_URI": "memory://",
            }
        )
        self.client = self.app.test_client()

    def _headers(self, role="client"):
        now = datetime.now(timezone.utc)
        token = jwt.encode(
            {
                "sub": str(uuid4()),
                "role": role,
                "type": "access",
                "iat": now,
                "exp": now + timedelta(minutes=5),
            },
            self.secret_key,
            algorithm="HS256",
        )
        return {"Authorization": f"Bearer {token}"}

    def test_client_cannot_access_technician_ticket_routes(self):
        response = self.client.get(
            "/api/technician/tickets",
            headers=self._headers("client"),
        )
        self.assertEqual(response.status_code, 404)

    def test_technician_can_access_technician_ticket_routes(self):
        session = Mock()
        session.scalars.return_value.all.return_value = []
        with patch(
            "app.api.Technician.tickets.get_session",
            return_value=session,
        ):
            response = self.client.get(
                "/api/technician/tickets",
                headers=self._headers("technician"),
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), [])

    def test_registration_rejects_short_and_blocklisted_passwords(self):
        with patch("app.api.auth.get_session") as get_session:
            short_response = self.client.post(
                "/api/auth/register",
                json={
                    "email": "short@example.com",
                    "password": "a" * 14,
                },
            )
            blocked_response = self.client.post(
                "/api/auth/register",
                json={
                    "email": "blocked@example.com",
                    "password": "PasswordPassword",
                },
            )

        self.assertEqual(short_response.status_code, 400)
        self.assertEqual(blocked_response.status_code, 400)
        get_session.assert_not_called()

    def test_password_change_enforces_mfa_dependent_minimum(self):
        user = SimpleNamespace(password_hash="old-hash", mfa_enabled=False)
        session = Mock()
        session.get.return_value = user

        with (
            patch("app.api.Client.users.get_session", return_value=session),
            patch("app.api.Client.users.verify_password", return_value=True),
            patch("app.api.Client.users.hash_password", return_value="new-hash"),
        ):
            short_without_mfa = self.client.patch(
                "/api/users/me/password",
                headers=self._headers(),
                json={
                    "current_password": "current",
                    "new_password": "a" * 14,
                },
            )
            accepted_without_mfa = self.client.patch(
                "/api/users/me/password",
                headers=self._headers(),
                json={
                    "current_password": "current",
                    "new_password": "a" * 15,
                },
            )
            user.mfa_enabled = True
            short_with_mfa = self.client.patch(
                "/api/users/me/password",
                headers=self._headers(),
                json={
                    "current_password": "current",
                    "new_password": "a" * 7,
                },
            )
            accepted_with_mfa = self.client.patch(
                "/api/users/me/password",
                headers=self._headers(),
                json={
                    "current_password": "current",
                    "new_password": "a" * 8,
                },
            )

        self.assertEqual(short_without_mfa.status_code, 400)
        self.assertEqual(accepted_without_mfa.status_code, 204)
        self.assertEqual(short_with_mfa.status_code, 400)
        self.assertEqual(accepted_with_mfa.status_code, 204)

    def test_locked_mfa_challenge_returns_423(self):
        challenge = SimpleNamespace(
            attempts=5,
            consumed_at=None,
            user_id=uuid4(),
        )
        session = Mock()
        session.scalar.return_value = challenge
        with patch("app.api.auth.get_session", return_value=session):
            response = self.client.post(
                "/api/auth/login/mfa",
                json={"challenge_id": "challenge", "code": "000000"},
            )

        self.assertEqual(response.status_code, 423)
        self.assertIsNotNone(challenge.consumed_at)

    def test_missing_or_expired_mfa_challenge_is_rejected(self):
        session = Mock()
        session.scalar.return_value = None
        with patch("app.api.auth.get_session", return_value=session):
            response = self.client.post(
                "/api/auth/login/mfa",
                json={"challenge_id": "expired-challenge", "code": "000000"},
            )

        self.assertEqual(response.status_code, 401)

    def test_oauth_callback_rejects_unknown_state(self):
        session = Mock()
        session.scalar.return_value = None
        with patch("app.api.auth.get_session", return_value=session):
            response = self.client.get(
                "/api/auth/google/callback?state=unknown&code=authorization-code"
            )

        self.assertEqual(response.status_code, 302)
        self.assertIn("oauth_error=invalid_state", response.location)

    def test_oauth_callback_rejects_nonce_mismatch(self):
        oauth_state = SimpleNamespace(
            nonce_hash=hash_auth_value("expected-nonce"),
            browser_binding_hash=hash_auth_value("browser-binding"),
            code_verifier="code-verifier",
            consumed_at=None,
        )
        session = Mock()
        session.scalar.return_value = oauth_state
        oauth_client = Mock()
        oauth_client.fetch_token.return_value = {"id_token": "id-token"}
        self.client.set_cookie(
            "oauth_tx_valid-state",
            "browser-binding",
            secure=True,
        )

        with (
            patch("app.api.auth.get_session", return_value=session),
            patch("app.api.auth.OAuth2Session", return_value=oauth_client),
            patch(
                "app.api.auth.id_token.verify_oauth2_token",
                return_value={"nonce": "unexpected-nonce"},
            ),
        ):
            response = self.client.get(
                "/api/auth/google/callback?state=valid-state&code=authorization-code",
                base_url="https://localhost",
            )

        self.assertEqual(response.status_code, 302)
        self.assertIn("oauth_error=invalid_nonce", response.location)
        self.assertIsNotNone(oauth_state.consumed_at)

    def test_oauth_exchange_code_can_only_be_used_once(self):
        oauth_exchange = SimpleNamespace(
            user_id=uuid4(),
            consumed_at=None,
        )
        user = SimpleNamespace(id=uuid4(), totp_enabled=False)
        session = Mock()
        session.scalar.side_effect = [oauth_exchange, None, None]
        session.get.return_value = user

        with (
            patch("app.api.auth.get_session", return_value=session),
            patch("app.api.auth._tokens", return_value=({"ok": True}, 200)),
        ):
            first_response = self.client.post(
                "/api/auth/google/exchange",
                json={"code": "one-time-code"},
            )
            second_response = self.client.post(
                "/api/auth/google/exchange",
                json={"code": "one-time-code"},
            )

        self.assertEqual(first_response.status_code, 200)
        self.assertEqual(second_response.status_code, 401)
        self.assertIsNotNone(oauth_exchange.consumed_at)

    def test_password_backed_user_can_disable_mfa_with_totp_code(self):
        user = SimpleNamespace(
            id=uuid4(),
            password_hash="password-hash",
            totp_enabled=True,
            mfa_enabled_at=datetime.now(timezone.utc),
            totp_secret_encrypted="encrypted-secret",
        )
        session = Mock()
        session.scalar.return_value = 0
        session.get.return_value = user

        with (
            patch("app.api.auth.get_session", return_value=session),
            patch("app.api.auth.verify_password", return_value=False),
            patch("app.api.auth._verify_totp", return_value=True),
            patch("app.api.auth.revoke_all_refresh_tokens"),
        ):
            response = self.client.post(
                "/api/auth/mfa/totp/disable",
                headers=self._headers(),
                json={"code": "123456"},
            )

        self.assertEqual(response.status_code, 204)
        self.assertFalse(user.totp_enabled)
        self.assertIsNone(user.mfa_enabled_at)

    def test_password_backed_user_can_disable_mfa_with_password(self):
        user = SimpleNamespace(
            id=uuid4(),
            password_hash="password-hash",
            totp_enabled=True,
            mfa_enabled_at=datetime.now(timezone.utc),
            totp_secret_encrypted="encrypted-secret",
        )
        session = Mock()
        session.scalar.return_value = 0
        session.get.return_value = user

        with (
            patch("app.api.auth.get_session", return_value=session),
            patch("app.api.auth.verify_password", return_value=True),
            patch("app.api.auth.needs_rehash", return_value=False),
            patch("app.api.auth.revoke_all_refresh_tokens"),
        ):
            response = self.client.post(
                "/api/auth/mfa/totp/disable",
                headers=self._headers(),
                json={"password": "valid-password"},
            )

        self.assertEqual(response.status_code, 204)
        self.assertFalse(user.totp_enabled)
        self.assertIsNone(user.mfa_enabled_at)


if __name__ == "__main__":
    unittest.main()
