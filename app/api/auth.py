import hmac
import secrets
import re
from datetime import datetime, timedelta, timezone

from authlib.integrations.requests_client import OAuth2Session
from flask import Blueprint, current_app, jsonify, request, redirect
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.auth.service import (
    create_access_token,
    create_refresh_token,
    hash_password,
    needs_rehash,
    revoke_refresh_token,
    rotate_refresh_token,
    verify_password,
)
from app.auth.decorators import login_required
from app.api.ticket_helpers import current_user_id
from app.auth.mfa import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    hash_auth_value,
)
from app.auth.password_policy import password_policy_error
from app.database import get_session
from app.extensions import limiter
from app.models import (
    MfaChallenge,
    MfaRecoveryCode,
    OAuthExchange,
    OAuthState,
    User,
    UserRole,
)
import pyotp


auth_bp = Blueprint("auth", __name__)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _login_account_key() -> str:
    data = request.get_json(silent=True)
    email = data.get("email") if isinstance(data, dict) else None
    normalized_email = email.strip().lower() if isinstance(email, str) else ""
    secret = str(current_app.config["SECRET_KEY"]).encode()
    return hmac.digest(
        secret,
        normalized_email.encode(),
        "sha256",
    ).hex()


@auth_bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    email = data.get("email")
    password = data.get("password", "")
    first_name = data.get("first_name")
    last_name = data.get("last_name")
    first_name = first_name.strip() if isinstance(first_name, str) else None
    last_name = last_name.strip() if isinstance(last_name, str) else None
    if not isinstance(email, str) or not EMAIL_PATTERN.fullmatch(email.strip()):
        return jsonify(error="invalid email"), 400
    email = email.strip().lower()
    password_error = password_policy_error(password)
    if password_error:
        return jsonify(error=password_error), 400
    if (first_name and len(first_name) > 100) or (
        last_name and len(last_name) > 100
    ):
        return jsonify(error="first name or last name too long"), 400

    user = User(
        email=email,
        password_hash=hash_password(password),
        first_name=first_name,
        last_name=last_name,
        role=UserRole.CLIENT,
    )
    session = get_session()
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        return jsonify(error="Email already registered"), 409

    return _tokens(user), 201


@auth_bp.post("/login")
@limiter.limit(
    "20 per 15 minutes",
    deduct_when=lambda response: response.status_code == 401,
)
@limiter.limit(
    "5 per 15 minutes",
    key_func=_login_account_key,
    deduct_when=lambda response: response.status_code == 401,
)
def login():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    user = get_session().scalar(
        select(User).where(
            User.email == data.get("email", "").strip().lower()
        )
    )
    password = data.get("password", "")
    if (
        user is None
        or not isinstance(password, str)
        or user.password_hash is None
        or not verify_password(password, user.password_hash)
    ):
        return jsonify(error="Invalid credentials"), 401
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        get_session().commit()
    if user.mfa_enabled:
        return _mfa_challenge(user)
    return _tokens(user)


@auth_bp.post("/login/mfa")
def login_mfa():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    challenge_value = data.get("challenge_id")
    code = data.get("code")
    if not isinstance(challenge_value, str) or not isinstance(code, str):
        return jsonify(error="challenge_id and code are required"), 400

    session = get_session()
    challenge = session.scalar(
        select(MfaChallenge).where(
            MfaChallenge.challenge_hash == hash_auth_value(challenge_value),
            MfaChallenge.consumed_at.is_(None),
            MfaChallenge.expires_at > datetime.now(timezone.utc),
        )
    )
    if challenge is None:
        return jsonify(error="Invalid or expired MFA challenge"), 401
    if challenge.attempts >= 5:
        challenge.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return jsonify(error="MFA challenge locked"), 423

    challenge.attempts += 1
    user = session.get(User, challenge.user_id)
    valid = False
    if user is not None and user.mfa_enabled and user.totp_secret_encrypted:
        secret = decrypt_totp_secret(
            user.totp_secret_encrypted,
            _totp_encryption_key(),
        )
        valid = pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
    if not valid:
        recovery = session.scalar(
            select(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == challenge.user_id,
                MfaRecoveryCode.code_hash == hash_auth_value(code.strip()),
                MfaRecoveryCode.used_at.is_(None),
            )
        )
        if recovery is not None:
            recovery.used_at = datetime.now(timezone.utc)
            valid = True
    if not valid:
        session.commit()
        return jsonify(error="Invalid MFA code"), 401

    challenge.consumed_at = datetime.now(timezone.utc)
    session.commit()
    return _tokens(user)


@auth_bp.post("/mfa/totp/setup")
@login_required
def totp_setup():
    user = get_session().get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404
    secret = pyotp.random_base32()
    user.totp_secret_encrypted = encrypt_totp_secret(
        secret,
        _totp_encryption_key(),
    )
    get_session().commit()
    name = user.email
    provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
        name=name,
        issuer_name="ZTID",
    )
    return jsonify(secret=secret, provisioning_uri=provisioning_uri)


@auth_bp.post("/mfa/totp/confirm")
@login_required
def totp_confirm():
    data = request.get_json(silent=True) or {}
    code = data.get("code") if isinstance(data, dict) else None
    session = get_session()
    user = session.get(User, current_user_id())
    if (
        user is None
        or not user.totp_secret_encrypted
        or not isinstance(code, str)
    ):
        return jsonify(error="Start MFA setup first"), 400
    secret = decrypt_totp_secret(
        user.totp_secret_encrypted,
        _totp_encryption_key(),
    )
    if not pyotp.TOTP(secret).verify(code.strip(), valid_window=1):
        return jsonify(error="Invalid TOTP code"), 400

    user.mfa_enabled = True
    user.mfa_enabled_at = datetime.now(timezone.utc)
    for row in session.scalars(
        select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)
    ):
        session.delete(row)
    recovery_codes = generate_recovery_codes()
    for recovery_code in recovery_codes:
        session.add(
            MfaRecoveryCode(
                user_id=user.id,
                code_hash=hash_auth_value(recovery_code),
            )
        )
    session.commit()
    return jsonify(recovery_codes=recovery_codes)


@auth_bp.post("/mfa/totp/disable")
@login_required
def totp_disable():
    data = request.get_json(silent=True) or {}
    code = data.get("code") if isinstance(data, dict) else None
    password = data.get("password") if isinstance(data, dict) else None
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404

    authenticated = (
        isinstance(password, str)
        and user.password_hash is not None
        and verify_password(password, user.password_hash)
    )
    if not authenticated and isinstance(code, str) and user.totp_secret_encrypted:
        secret = decrypt_totp_secret(
            user.totp_secret_encrypted,
            _totp_encryption_key(),
        )
        authenticated = pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
    if not authenticated:
        return jsonify(error="Password or TOTP code required"), 401

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    user.mfa_enabled = False
    user.mfa_enabled_at = None
    user.totp_secret_encrypted = None
    for row in session.scalars(
        select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)
    ):
        session.delete(row)
    session.commit()
    return "", 204


@auth_bp.get("/google/start")
def google_start():
    from flask import current_app

    client_id = current_app.config["GOOGLE_CLIENT_ID"]
    client_secret = current_app.config["GOOGLE_CLIENT_SECRET"]
    redirect_uri = current_app.config["GOOGLE_REDIRECT_URI"]
    if not client_id or not client_secret:
        return jsonify(error="Google OAuth is not configured"), 503

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    session = get_session()
    session.add(
        OAuthState(
            state_hash=hash_auth_value(state),
            nonce_hash=hash_auth_value(nonce),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    )
    session.commit()

    google = OAuth2Session(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        scope=["openid", "email", "profile"],
    )
    authorization_url, _ = google.create_authorization_url(
        "https://accounts.google.com/o/oauth2/v2/auth",
        state=state,
        nonce=nonce,
    )
    return redirect(authorization_url)


@auth_bp.get("/google/callback")
def google_callback():
    from flask import current_app

    state = request.args.get("state")
    code = request.args.get("code")
    if not state or not code:
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=cancelled")

    session = get_session()
    oauth_state = session.scalar(
        select(OAuthState).where(
            OAuthState.state_hash == hash_auth_value(state),
            OAuthState.consumed_at.is_(None),
            OAuthState.expires_at > datetime.now(timezone.utc),
        )
    )
    if oauth_state is None:
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=invalid_state")

    google = OAuth2Session(
        client_id=current_app.config["GOOGLE_CLIENT_ID"],
        client_secret=current_app.config["GOOGLE_CLIENT_SECRET"],
        redirect_uri=current_app.config["GOOGLE_REDIRECT_URI"],
    )
    try:
        token = google.fetch_token(
            "https://oauth2.googleapis.com/token",
            authorization_response=request.url,
        )
        claims = id_token.verify_oauth2_token(
            token["id_token"],
            google_requests.Request(),
            current_app.config["GOOGLE_CLIENT_ID"],
        )
    except Exception:
        oauth_state.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=invalid_token")

    nonce_hash = hash_auth_value(str(claims.get("nonce", "")))
    if nonce_hash != oauth_state.nonce_hash:
        oauth_state.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=invalid_nonce")
    if claims.get("email_verified") is not True:
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=email_not_verified")

    email = str(claims.get("email", "")).strip().lower()
    subject = str(claims.get("sub", ""))
    if not email or not subject:
        return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=invalid_profile")

    user = session.scalar(select(User).where(User.google_subject == subject))
    if user is None:
        user = session.scalar(select(User).where(User.email == email))
    if user is not None:
        if user.role != UserRole.CLIENT:
            return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error=client_only")
        user.google_subject = subject
        user.auth_provider = "google" if user.auth_provider == "google" else "linked"
    else:
        user = User(
            email=email,
            password_hash=None,
            first_name=str(claims.get("given_name") or "") or None,
            last_name=str(claims.get("family_name") or "") or None,
            role=UserRole.CLIENT,
            google_subject=subject,
            auth_provider="google",
        )
        session.add(user)
        session.flush()

    oauth_state.consumed_at = datetime.now(timezone.utc)
    exchange_code = secrets.token_urlsafe(32)
    session.add(
        OAuthExchange(
            user_id=user.id,
            code_hash=hash_auth_value(exchange_code),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=current_app.config["OAUTH_EXCHANGE_MINUTES"]),
        )
    )
    session.commit()
    return redirect(
        f"{current_app.config['FRONTEND_URL']}/oauth/callback?code={exchange_code}"
    )


@auth_bp.post("/google/exchange")
def google_exchange():
    data = request.get_json(silent=True) or {}
    code = data.get("code") if isinstance(data, dict) else None
    if not isinstance(code, str):
        return jsonify(error="code is required"), 400
    session = get_session()
    exchange = session.scalar(
        select(OAuthExchange).where(
            OAuthExchange.code_hash == hash_auth_value(code),
            OAuthExchange.consumed_at.is_(None),
            OAuthExchange.expires_at > datetime.now(timezone.utc),
        )
    )
    if exchange is None:
        return jsonify(error="Invalid or expired OAuth code"), 401
    user = session.get(User, exchange.user_id)
    if user is None:
        return jsonify(error="User not found"), 404
    exchange.consumed_at = datetime.now(timezone.utc)
    session.commit()
    if user.mfa_enabled:
        return _mfa_challenge(user)
    return _tokens(user)


@auth_bp.post("/refresh")
def refresh():
    token = (request.get_json(silent=True) or {}).get("refresh_token", "")
    try:
        row, new_refresh_token = rotate_refresh_token(token)
    except ValueError:
        return jsonify(error="Invalid refresh token"), 401
    return jsonify(
        access_token=create_access_token(row.id, row.role.value),
        refresh_token=new_refresh_token,
        token_type="Bearer",
    )


@auth_bp.post("/logout")
def logout():
    token = (request.get_json(silent=True) or {}).get("refresh_token", "")
    revoke_refresh_token(token)
    return "", 204


def _tokens(user: User) -> tuple:
    return jsonify(
        access_token=create_access_token(user.id, user.role.value),
        refresh_token=create_refresh_token(user.id),
        token_type="Bearer",
    )


def _mfa_challenge(user: User) -> tuple:
    challenge = secrets.token_urlsafe(32)
    session = get_session()
    session.add(
        MfaChallenge(
            user_id=user.id,
            challenge_hash=hash_auth_value(challenge),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=_challenge_minutes()),
        )
    )
    session.commit()
    return jsonify(mfa_required=True, challenge_id=challenge), 200


def _challenge_minutes() -> int:
    from flask import current_app

    return current_app.config["MFA_CHALLENGE_MINUTES"]


def _totp_encryption_key() -> str:
    from flask import current_app

    return current_app.config["TOTP_ENCRYPTION_KEY"] or current_app.config["SECRET_KEY"]
