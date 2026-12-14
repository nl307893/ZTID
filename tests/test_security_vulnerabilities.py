"""Tests for typical web vulnerabilities (OWASP Top 10): SQL injection, XSS,
broken access control (IDOR), mass assignment, JWT forgery, CORS and DoS."""

import base64
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import jwt
from sqlalchemy import text

from app import create_app
from app.database import get_db

SECRET_KEY = "test-secret-key-for-security-tests-32b"

SQL_INJECTION_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1 --",
    "admin'--",
    "'; DROP TABLE users; --",
    "1' UNION SELECT email, password_hash FROM users --",
]

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(document.cookie)>",
    "javascript:alert(1)",
]


def _b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class SecurityWithoutDatabaseTestCase(unittest.TestCase):
    """Attacks rejected before any database access."""

    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "INIT_DB": False,
                "SECRET_KEY": SECRET_KEY,
                "RATELIMIT_STORAGE_URI": "memory://",
            }
        )
        self.client = self.app.test_client()

    def _claims(self, **overrides):
        now = datetime.now(timezone.utc)
        claims = {
            "sub": str(uuid4()),
            "role": "client",
            "type": "access",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        }
        claims.update(overrides)
        return claims

    def _get_with_token(self, token, path="/api/tickets"):
        return self.client.get(path, headers={"Authorization": f"Bearer {token}"})

    def test_jwt_with_alg_none_is_rejected(self):
        claims = self._claims(role="technician")
        claims["iat"] = int(claims["iat"].timestamp())
        claims["exp"] = int(claims["exp"].timestamp())
        token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url(claims)}."

        response = self._get_with_token(token, "/api/technician/tickets")

        self.assertEqual(response.status_code, 401)

    def test_jwt_signed_with_other_key_is_rejected(self):
        token = jwt.encode(
            self._claims(role="technician"),
            "attacker-controlled-key-at-least-32-bytes",
            algorithm="HS256",
        )

        response = self._get_with_token(token, "/api/technician/tickets")

        self.assertEqual(response.status_code, 401)

    def test_jwt_with_tampered_role_claim_is_rejected(self):
        token = jwt.encode(self._claims(), SECRET_KEY, algorithm="HS256")
        header, payload, signature = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        claims["role"] = "technician"
        forged = f"{header}.{_b64url(claims)}.{signature}"

        response = self._get_with_token(forged, "/api/technician/tickets")

        self.assertEqual(response.status_code, 401)

    def test_jwt_of_other_type_or_expired_is_rejected(self):
        refresh_type = jwt.encode(
            self._claims(type="refresh"), SECRET_KEY, algorithm="HS256"
        )
        past = datetime.now(timezone.utc) - timedelta(minutes=10)
        expired = jwt.encode(
            self._claims(iat=past, exp=past + timedelta(minutes=5)),
            SECRET_KEY,
            algorithm="HS256",
        )

        self.assertEqual(self._get_with_token(refresh_type).status_code, 401)
        self.assertEqual(self._get_with_token(expired).status_code, 401)
        self.assertEqual(self.client.get("/api/tickets").status_code, 401)

    def test_sql_injection_in_url_path_never_reaches_database(self):
        token = jwt.encode(self._claims(), SECRET_KEY, algorithm="HS256")
        with patch("app.api.Client.tickets.get_session") as get_session:
            for payload in SQL_INJECTION_PAYLOADS:
                with self.subTest(payload=payload):
                    response = self._get_with_token(token, f"/api/tickets/{payload}")
                    self.assertEqual(response.status_code, 404)
        get_session.assert_not_called()

    def test_cors_does_not_allow_untrusted_origin(self):
        evil = self.client.get(
            "/api/health", headers={"Origin": "https://evil.example"}
        )
        trusted = self.client.get(
            "/api/health", headers={"Origin": "http://localhost:5173"}
        )

        self.assertNotIn("Access-Control-Allow-Origin", evil.headers)
        self.assertEqual(
            trusted.headers["Access-Control-Allow-Origin"], "http://localhost:5173"
        )

    def test_oversized_request_body_is_rejected(self):
        token = jwt.encode(self._claims(), SECRET_KEY, algorithm="HS256")
        response = self.client.post(
            "/api/tickets",
            data="x" * (self.app.config["MAX_CONTENT_LENGTH"] + 1),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(response.status_code, 413)

    def test_responses_forbid_mime_sniffing(self):
        response = self.client.get("/api/health")

        self.assertEqual(response.content_type, "application/json")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")


class SecurityWithDatabaseTestCase(unittest.TestCase):
    """Attacks run end-to-end against a real PostgreSQL database."""

    def setUp(self):
        database_url = os.getenv("TEST_DATABASE_URL")
        if not database_url:
            self.skipTest("Ustaw TEST_DATABASE_URL, aby uruchomić testy PostgreSQL")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": database_url,
                "SECRET_KEY": SECRET_KEY,
                # Rate limiting has its own test; here it would hide the result.
                "RATELIMIT_ENABLED": False,
            }
        )
        self.client = self.app.test_client()
        self.emails = []

    def tearDown(self):
        with self.app.app_context():
            for email in self.emails:
                get_db().execute(
                    text("DELETE FROM users WHERE email = :email"),
                    {"email": email},
                )
            get_db().commit()

    def _register(self, **extra):
        email = f"{uuid4()}@example.com"
        self.emails.append(email)
        response = self.client.post(
            "/api/auth/register",
            json={"email": email, "password": "correct-password", **extra},
        )
        self.assertEqual(response.status_code, 201)
        token = response.get_json()["access_token"]
        return email, {"Authorization": f"Bearer {token}"}

    def _create_ticket(self, headers, **overrides):
        payload = {
            "title": "Awaria drukarki",
            "description": "Drukarka nie drukuje",
            "category": "hardware",
            "priority": "high",
            **overrides,
        }
        response = self.client.post("/api/tickets", json=payload, headers=headers)
        self.assertEqual(response.status_code, 201)
        return response.get_json()

    def test_sql_injection_in_login_does_not_bypass_authentication(self):
        email, _headers = self._register()

        for payload in SQL_INJECTION_PAYLOADS:
            with self.subTest(field="email", payload=payload):
                response = self.client.post(
                    "/api/auth/login",
                    json={"email": email + payload, "password": "wrong"},
                )
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("access_token", response.get_json())
            with self.subTest(field="password", payload=payload):
                response = self.client.post(
                    "/api/auth/login", json={"email": email, "password": payload}
                )
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("access_token", response.get_json())

    def test_sql_injection_payload_is_stored_as_plain_text(self):
        _email, headers = self._register()
        title = "'; DROP TABLE tickets; --"
        description = "1' UNION SELECT email, password_hash FROM users --"

        ticket = self._create_ticket(headers, title=title, description=description)
        fetched = self.client.get(f"/api/tickets/{ticket['id']}", headers=headers)
        listed = self.client.get("/api/tickets", headers=headers)

        self.assertEqual(fetched.get_json()["title"], title)
        self.assertEqual(fetched.get_json()["description"], description)
        self.assertEqual(len(listed.get_json()), 1)
        self.assertNotIn("$argon2", fetched.get_data(as_text=True))
        with self.app.app_context():
            count = get_db().execute(text("SELECT count(*) FROM tickets")).scalar()
        self.assertGreaterEqual(count, 1)

    def test_stored_xss_payload_is_returned_only_as_json_data(self):
        _email, headers = self._register()
        response = self.client.patch(
            "/api/users/me/name",
            json={"first_name": XSS_PAYLOADS[2], "last_name": "Test"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 200)

        for payload in XSS_PAYLOADS:
            with self.subTest(payload=payload):
                ticket = self._create_ticket(
                    headers, title=payload, description=payload
                )
                comment = self.client.post(
                    f"/api/tickets/{ticket['id']}/comments",
                    json={"content": payload},
                    headers=headers,
                )
                self.assertEqual(comment.status_code, 201)

                for response in (
                    self.client.get(f"/api/tickets/{ticket['id']}", headers=headers),
                    self.client.get(
                        f"/api/tickets/{ticket['id']}/comments", headers=headers
                    ),
                ):
                    # Never served as HTML; React escapes it when rendering text.
                    self.assertEqual(response.content_type, "application/json")
                    self.assertEqual(
                        response.headers.get("X-Content-Type-Options"), "nosniff"
                    )
                fetched = self.client.get(
                    f"/api/tickets/{ticket['id']}", headers=headers
                ).get_json()
                self.assertEqual(fetched["title"], payload)
                self.assertIn("<svg onload=", fetched["client_name"])

    def test_client_cannot_modify_or_comment_other_users_ticket(self):
        _owner_email, owner = self._register()
        _attacker_email, attacker = self._register()
        ticket = self._create_ticket(owner)
        url = f"/api/tickets/{ticket['id']}"

        attacks = [
            self.client.patch(url, json={"title": "hacked"}, headers=attacker),
            self.client.delete(url, headers=attacker),
            self.client.post(
                f"{url}/comments", json={"content": "hacked"}, headers=attacker
            ),
            self.client.get(f"{url}/comments", headers=attacker),
        ]

        for response in attacks:
            self.assertEqual(response.status_code, 404)
        unchanged = self.client.get(url, headers=owner)
        self.assertEqual(unchanged.status_code, 200)
        self.assertEqual(unchanged.get_json()["title"], ticket["title"])
        comments = self.client.get(f"{url}/comments", headers=owner).get_json()
        self.assertEqual(comments, [])

    def test_client_cannot_read_other_users_profile(self):
        _owner_email, owner = self._register()
        _attacker_email, attacker = self._register()
        owner_id = self.client.get("/api/users/me", headers=owner).get_json()["id"]

        response = self.client.get(f"/api/users/{owner_id}", headers=attacker)

        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            self.client.get(f"/api/users/{owner_id}", headers=owner).status_code, 200
        )

    def test_mass_assignment_cannot_escalate_role_or_ticket_fields(self):
        _email, headers = self._register(role="technician")
        token = headers["Authorization"].split(" ", 1)[1]
        claims = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        self.assertEqual(claims["role"], "client")
        self.assertEqual(
            self.client.get("/api/technician/tickets", headers=headers).status_code,
            404,
        )

        _other_email, other = self._register()
        other_id = self.client.get("/api/users/me", headers=other).get_json()["id"]
        ticket = self._create_ticket(
            headers,
            status="closed",
            client_id=other_id,
            technician_id=other_id,
        )

        self.assertEqual(ticket["status"], "new")
        self.assertIsNone(ticket["technician_name"])
        self.assertEqual(self.client.get("/api/tickets", headers=other).get_json(), [])

    def test_login_does_not_reveal_whether_account_exists(self):
        email, _headers = self._register()

        existing = self.client.post(
            "/api/auth/login", json={"email": email, "password": "wrong-password"}
        )
        missing = self.client.post(
            "/api/auth/login",
            json={"email": f"missing-{uuid4()}@example.com", "password": "wrong-password"},
        )

        self.assertEqual(existing.status_code, missing.status_code)
        self.assertEqual(existing.get_json(), missing.get_json())


if __name__ == "__main__":
    unittest.main()
