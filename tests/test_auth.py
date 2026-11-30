import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import pyotp

from sqlalchemy import text

from app import create_app
from app.auth.mfa import hash_auth_value
from app.database import get_db


class AuthEndpointTestCase(unittest.TestCase):
    def setUp(self):
        database_url = os.getenv("TEST_DATABASE_URL")
        if not database_url:
            self.skipTest("Ustaw TEST_DATABASE_URL, aby uruchomić testy PostgreSQL")
        self.app = create_app(
            {"TESTING": True, "DATABASE_URL": database_url}
        )
        self.client = self.app.test_client()
        self.email = f"{uuid4()}@example.com"

    def tearDown(self):
        with self.app.app_context():
            get_db().execute(
                text("DELETE FROM users WHERE email = :email"),
                {"email": self.email},
            )
            get_db().commit()

    def test_register_login_refresh_and_logout(self):
        credentials = {"email": self.email, "password": "correct-password"}
        response = self.client.post("/api/auth/register", json=credentials)
        self.assertEqual(response.status_code, 201)
        tokens = response.get_json()
        self.assertIn("access_token", tokens)
        self.assertIn("refresh_token", tokens)

        response = self.client.post("/api/auth/login", json=credentials)
        self.assertEqual(response.status_code, 200)
        login_tokens = response.get_json()

        response = self.client.post(
            "/api/auth/refresh",
            json={"refresh_token": login_tokens["refresh_token"]},
        )
        self.assertEqual(response.status_code, 200)
        refreshed_tokens = response.get_json()

        response = self.client.post(
            "/api/auth/refresh",
            json={"refresh_token": login_tokens["refresh_token"]},
        )
        self.assertEqual(response.status_code, 401)

        response = self.client.post(
            "/api/auth/logout",
            json={"refresh_token": refreshed_tokens["refresh_token"]},
        )
        self.assertEqual(response.status_code, 204)

    def test_register_and_login_validate_credentials(self):
        response = self.client.post(
            "/api/auth/register",
            json={"email": "invalid-email", "password": "correct-password"},
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            "/api/auth/register",
            json={"email": self.email, "password": "short"},
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            "/api/auth/login",
            json={"email": self.email, "password": "wrong-password"},
        )
        self.assertEqual(response.status_code, 401)

    def test_totp_setup_confirm_and_login_challenge(self):
        credentials = {"email": self.email, "password": "correct-password"}
        response = self.client.post("/api/auth/register", json=credentials)
        self.assertEqual(response.status_code, 201)
        tokens = response.get_json()

        response = self.client.post(
            "/api/auth/mfa/totp/setup",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        self.assertEqual(response.status_code, 200)
        setup = response.get_json()
        code = pyotp.TOTP(setup["secret"]).now()

        response = self.client.post(
            "/api/auth/mfa/totp/confirm",
            json={"code": code},
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        self.assertEqual(response.status_code, 200)
        confirmed = response.get_json()
        self.assertEqual(len(confirmed["recovery_codes"]), 10)

        response = self.client.post("/api/auth/login", json=credentials)
        self.assertEqual(response.status_code, 200)
        challenge = response.get_json()
        self.assertTrue(challenge["mfa_required"])

        response = self.client.post(
            "/api/auth/login/mfa",
            json={
                "challenge_id": challenge["challenge_id"],
                "code": self._next_totp_code(setup["secret"]),
            },
        )
        self.assertEqual(response.status_code, 200)
        mfa_tokens = response.get_json()
        self.assertIn("access_token", mfa_tokens)

    def _register_and_enable_mfa(self):
        credentials = {
            "email": self.email,
            "password": "correct-password",
        }
        response = self.client.post("/api/auth/register", json=credentials)
        self.assertEqual(response.status_code, 201)
        tokens = response.get_json()
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}

        response = self.client.post(
            "/api/auth/mfa/totp/setup",
            headers=headers,
        )
        self.assertEqual(response.status_code, 200)
        setup = response.get_json()
        response = self.client.post(
            "/api/auth/mfa/totp/confirm",
            json={"code": pyotp.TOTP(setup["secret"]).now()},
            headers=headers,
        )
        self.assertEqual(response.status_code, 200)
        return (
            credentials,
            headers,
            setup["secret"],
            response.get_json()["recovery_codes"],
        )

    def _next_totp_code(self, secret):
        totp = pyotp.TOTP(secret)
        next_step = int(datetime.now(timezone.utc).timestamp()) // totp.interval + 1
        return totp.at(next_step * totp.interval)

    def test_recovery_code_can_only_be_used_once(self):
        credentials, _headers, _secret, recovery_codes = (
            self._register_and_enable_mfa()
        )

        first_challenge = self.client.post(
            "/api/auth/login",
            json=credentials,
        ).get_json()["challenge_id"]
        response = self.client.post(
            "/api/auth/login/mfa",
            json={
                "challenge_id": first_challenge,
                "code": recovery_codes[0],
            },
        )
        self.assertEqual(response.status_code, 200)

        second_challenge = self.client.post(
            "/api/auth/login",
            json=credentials,
        ).get_json()["challenge_id"]
        response = self.client.post(
            "/api/auth/login/mfa",
            json={
                "challenge_id": second_challenge,
                "code": recovery_codes[0],
            },
        )
        self.assertEqual(response.status_code, 401)

    def test_mfa_challenge_locks_after_five_invalid_codes(self):
        credentials, _headers, _secret, _recovery_codes = (
            self._register_and_enable_mfa()
        )
        challenge_id = self.client.post(
            "/api/auth/login",
            json=credentials,
        ).get_json()["challenge_id"]

        with patch(
            "app.api.auth._verify_totp",
            return_value=False,
        ), patch(
            "app.api.auth._consume_recovery_code",
            return_value=False,
        ):
            for _ in range(5):
                response = self.client.post(
                    "/api/auth/login/mfa",
                    json={"challenge_id": challenge_id, "code": "000000"},
                )
                self.assertEqual(response.status_code, 401)

            response = self.client.post(
                "/api/auth/login/mfa",
                json={"challenge_id": challenge_id, "code": "000000"},
            )

        self.assertEqual(response.status_code, 423)

    def test_expired_mfa_challenge_is_rejected(self):
        credentials, _headers, _secret, _recovery_codes = (
            self._register_and_enable_mfa()
        )
        challenge_id = self.client.post(
            "/api/auth/login",
            json=credentials,
        ).get_json()["challenge_id"]
        with self.app.app_context():
            get_db().execute(
                text(
                    "UPDATE mfa_challenges SET expires_at = :expires_at "
                    "WHERE challenge_hash = :challenge_hash"
                ),
                {
                    "expires_at": datetime.now(timezone.utc)
                    - timedelta(minutes=1),
                    "challenge_hash": hash_auth_value(challenge_id),
                },
            )
            get_db().commit()

        response = self.client.post(
            "/api/auth/login/mfa",
            json={"challenge_id": challenge_id, "code": "000000"},
        )

        self.assertEqual(response.status_code, 401)

    def test_password_user_can_disable_mfa_with_totp_code(self):
        _credentials, headers, secret, _recovery_codes = (
            self._register_and_enable_mfa()
        )

        response = self.client.post(
            "/api/auth/mfa/totp/disable",
            headers=headers,
            json={"code": self._next_totp_code(secret)},
        )

        self.assertEqual(response.status_code, 204)
