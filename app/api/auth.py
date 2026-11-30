import hmac
import secrets
import re
from datetime import datetime, timedelta, timezone, UTC
from uuid import UUID

from authlib.integrations.requests_client import OAuth2Session
from flask import Blueprint, current_app, jsonify, redirect, request
from flask.typing import ResponseReturnValue
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import or_
import webauthn
from webauthn.helpers import (
	options_to_json_dict,
    parse_authentication_credential_json,
    parse_registration_credential_json,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
	AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialHint,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.auth.service import (
    create_access_token,
    create_refresh_token,
    hash_password,
    needs_rehash,
    revoke_refresh_token,
    revoke_all_refresh_tokens,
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
    KnownAuthenticators,
    MfaChallenge,
    MfaRecoveryCode,
    OAuthExchange,
    OAuthState,
    User,
    UserRole,
    WebAuthnCredential,
    WebAuthnChallenge,
)
import pyotp


auth_bp = Blueprint("auth", __name__)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 12

@auth_bp.record_once
def _validate_auth_config(state):
    config = state.app.config
    key = config.get("TOTP_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError(
            "TOTP_ENCRYPTION_KEY must be set (separate from SECRET_KEY)"
        )
    if key == config.get("SECRET_KEY"):
        raise RuntimeError("TOTP_ENCRYPTION_KEY must differ from SECRET_KEY")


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
        .with_for_update()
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
    used_recovery_code = False
    if user is not None and user.totp_enabled:
        valid = _verify_totp(user, code)
        if not valid:
            used_recovery_code = _consume_recovery_code(
                session, user.id, code
            )
            valid = used_recovery_code
    if not valid:
        session.commit()
        return jsonify(error="Invalid MFA code"), 401

    challenge.consumed_at = datetime.now(timezone.utc)
    if used_recovery_code:
        revoke_all_refresh_tokens(user.id)
    session.commit()
    return _tokens(user)


@auth_bp.post("/mfa/totp/setup")
@login_required
def totp_setup():
    user = get_session().get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404
    if user.totp_enabled is True:
        return jsonify(error="MFA is already enabled"), 400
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

    user.totp_enabled = True
    user.mfa_enabled_at = datetime.now(timezone.utc)
    session.execute(
        delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)
    )
    recovery_codes = generate_recovery_codes()
    for recovery_code in recovery_codes:
        session.add(
            MfaRecoveryCode(
                user_id=user.id,
                code_hash=hash_auth_value(normalize_recovery_code(recovery_code)),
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

    authenticated_by_password = (
        user.password_hash is not None
        and isinstance(password, str)
        and verify_password(password, user.password_hash)
    )
    if authenticated_by_password and needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    authenticated_by_totp = (
        not authenticated_by_password
        and isinstance(code, str)
        and _verify_totp(user, code)
    )
    authenticated = authenticated_by_password or authenticated_by_totp

    if not authenticated:
        return jsonify(
            error="Password or TOTP code required"
            if user.password_hash is not None
            else "TOTP code required"
        ), 401

    user.totp_enabled = False
    user.mfa_enabled_at = None
    user.totp_secret_encrypted = None
    session.execute(
        delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)
    )
    revoke_all_refresh_tokens(user.id)
    session.commit()
    return "", 204


@auth_bp.get("/mfa/webauthn/options")
@login_required
def mfa_webauthn_create_options() -> ResponseReturnValue:
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404

    existing_credential_ids = session.scalars(
        select(WebAuthnCredential.credential_id).where(
            WebAuthnCredential.user_id == user.id
        )
    )
    registration_options = webauthn.generate_registration_options(
        rp_id=current_app.config["DOMAIN"],
        rp_name="Service desk",
        user_name=user.email,
        user_id=user.id,
        user_display_name=user.full_name,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM,
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.DISCOURAGED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id) for id in existing_credential_ids
        ],
        hints=[PublicKeyCredentialHint.SECURITY_KEY, PublicKeyCredentialHint.HYBRID]
    )
    challenge = WebAuthnChallenge(
        user_id=user.id, challenge=registration_options.challenge
    )
    session.add(challenge)
    session.commit()
    return jsonify(
        webauthn_challenge_id=challenge.challenge_id,
        options=options_to_json_dict(registration_options),
    )


@auth_bp.post("/mfa/webauthn")
@login_required
def mfa_webauthn_create() -> ResponseReturnValue:
    data = request.json
    if not isinstance(data, dict):
        return jsonify(error="Bad request"), 400
    challenge_id = data.get("webauthn_challenge_id")
    credential = data.get("credential")
    if not isinstance(challenge_id, str) or not isinstance(credential, dict):
        return jsonify(error="Bad request"), 400
    challenge_id = UUID(challenge_id)
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404

    challenge = session.scalar(
        select(WebAuthnChallenge).where(
            WebAuthnChallenge.challenge_id == challenge_id,
            WebAuthnChallenge.user_id == user.id,
        )
    )
    if challenge is None:
        return jsonify(error="Challenge not found"), 404
    now = datetime.now(tz=UTC)
    last_valid = now - timedelta(minutes=current_app.config["MFA_CHALLENGE_MINUTES"])
    # Used challenges must be deleted immediately, even if verification fails
    session.execute(
        delete(WebAuthnChallenge).where(
            or_(
                WebAuthnChallenge.challenge_id == challenge_id,
                WebAuthnChallenge.created_at < last_valid,
            )
        )
    )
    session.commit()
    if challenge.created_at < last_valid:
        return jsonify(error="Challenge expired"), 401

    credential = parse_registration_credential_json(credential)
    try:
        verification = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=challenge.challenge,
            expected_rp_id=current_app.config["DOMAIN"],
            expected_origin=current_app.config["FRONTEND_URL"],
        )
    except Exception as e:
        return jsonify(error=e.args[0]), 401

    cred_name = session.scalar(
        select(KnownAuthenticators.friendly_name).where(
            KnownAuthenticators.aaguid == verification.aaguid
        )
    )

    webauthn_credential = WebAuthnCredential(
        credential_id=verification.credential_id,
        user_id=user.id,
        credential_public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
        name=cred_name or "Unknown",
        aaguid=verification.aaguid,
        transports=credential.response.transports,
        device_type=verification.credential_device_type,
        backed_up=verification.credential_backed_up,
    )
    session.add(webauthn_credential)
    recovery_codes: list[str] | None = None
    if not user.totp_enabled:
        recovery_codes = generate_recovery_codes()
        for recovery_code in recovery_codes:
            session.add(
                MfaRecoveryCode(
                    user_id=user.id,
                    code_hash=hash_auth_value(normalize_recovery_code(recovery_code)),
                )
            )
    session.commit()
    return jsonify(recovery_codes=recovery_codes)


@auth_bp.post("/login/mfa/webauthn/options")
def mfa_webauthn_verify_option() -> ResponseReturnValue:
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    challenge_value = data.get("challenge_id")
    if not isinstance(challenge_value, str):
        return jsonify(error="challenge_id is required"), 400

    session = get_session()
    challenge = session.scalar(
        select(MfaChallenge)
        .where(
            MfaChallenge.challenge_hash == hash_auth_value(challenge_value),
            MfaChallenge.consumed_at.is_(None),
            MfaChallenge.expires_at > datetime.now(timezone.utc),
        )
        .with_for_update()
    )
    if challenge is None:
        return jsonify(error="Invalid or expired MFA challenge"), 401
    if challenge.attempts >= 5:
        challenge.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return jsonify(error="MFA challenge locked"), 423

    user = session.get(User, challenge.user_id)
    if user is None:
        return jsonify(error="User not found"), 404

    options = webauthn.generate_authentication_options(
        rp_id=current_app.config["DOMAIN"],
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=c.credential_id, transports=c.transports)
            for c in user.webauthn_credentials
        ],
    )
    challenge = WebAuthnChallenge(
        user_id=user.id,
        challenge=options.challenge,
    )
    session.add(challenge)
    session.commit()
    return jsonify(
        webauthn_challenge_id=challenge.challenge_id,
        options=options_to_json_dict(options),
    )


@auth_bp.post("/login/mfa/webauthn")
def mfa_webauthn_verify() -> ResponseReturnValue:
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    challenge_value = data.get("challenge_id")
    challenge_id = data.get("webauthn_challenge_id")
    credential = data.get("credential")
    if (
        not isinstance(challenge_value, str)
        or not isinstance(challenge_id, str)
        or not isinstance(credential, dict)
    ):
        return (
            jsonify(
                error="challenge_id, webauthn_challenge_id and credential are required"
            ),
            400,
        )
    challenge_id = UUID(challenge_id)

    session = get_session()
    challenge = session.scalar(
        select(MfaChallenge)
        .where(
            MfaChallenge.challenge_hash == hash_auth_value(challenge_value),
            MfaChallenge.consumed_at.is_(None),
            MfaChallenge.expires_at > datetime.now(timezone.utc),
        )
        .with_for_update()
    )
    if challenge is None:
        return jsonify(error="Invalid or expired MFA challenge"), 401
    if challenge.attempts >= 5:
        challenge.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return jsonify(error="MFA challenge locked"), 423

    challenge.attempts += 1
    user = session.get(User, challenge.user_id)
    if user is None:
        session.commit()
        return jsonify(error="User not found"), 404

    challenge = session.scalar(
        select(WebAuthnChallenge).where(
            WebAuthnChallenge.challenge_id == challenge_id,
            WebAuthnChallenge.user_id == user.id,
        )
    )
    if challenge is None:
        session.commit()
        return jsonify(error="Challenge not found"), 404
    now = datetime.now(tz=UTC)
    last_valid = now - timedelta(minutes=current_app.config["MFA_CHALLENGE_MINUTES"])
    # Used challenges must be deleted immediately, even if verification fails
    session.execute(
        delete(WebAuthnChallenge).where(
            or_(
                WebAuthnChallenge.challenge_id == challenge_id,
                WebAuthnChallenge.created_at < last_valid,
            )
        )
    )
    session.commit()
    if challenge.created_at < last_valid:
        return jsonify(error="Challenge expired"), 401

    credential = parse_authentication_credential_json(credential)
    saved_credential = session.scalar(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == credential.raw_id,
            WebAuthnCredential.user_id == user.id,
        )
    )
    if saved_credential is None:
        return jsonify(error="Credential is not registered"), 401

    try:
        verification = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=challenge.challenge,
            expected_rp_id=current_app.config["DOMAIN"],
            expected_origin=current_app.config["FRONTEND_URL"],
            credential_public_key=saved_credential.credential_public_key,
            credential_current_sign_count=saved_credential.sign_count,
        )
    except Exception as e:
        return jsonify(error=e.args[0]), 401

    saved_credential.sign_count = verification.new_sign_count
    saved_credential.device_type = verification.credential_device_type
    saved_credential.backed_up = verification.credential_backed_up
    saved_credential.last_used = now
    challenge.consumed_at = now
    session.commit()
    return _tokens(user)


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
    state = request.args.get("state")
    code = request.args.get("code")
    if not state or not code:
        return _oauth_error("cancelled")

    session = get_session()
    oauth_state = session.scalar(
        select(OAuthState)
        .where(
            OAuthState.state_hash == hash_auth_value(state),
            OAuthState.consumed_at.is_(None),
            OAuthState.expires_at > datetime.now(timezone.utc),
        )
        .with_for_update()
    )
    if oauth_state is None:
        return _oauth_error("invalid_state")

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
        return _oauth_error("invalid_token")

    nonce_hash = hash_auth_value(str(claims.get("nonce", "")))
    if nonce_hash != oauth_state.nonce_hash:
        oauth_state.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return _oauth_error("invalid_nonce")
    if claims.get("email_verified") is not True:
        return _oauth_error("email_not_verified")

    email = str(claims.get("email", "")).strip().lower()
    subject = str(claims.get("sub", ""))
    if not email or not subject:
        return _oauth_error("invalid_profile")

    user = session.scalar(select(User).where(User.google_subject == subject))
    if user is None:
        user = session.scalar(select(User).where(User.email == email))
    if user is not None:
        if user.role != UserRole.CLIENT:
            return _oauth_error("client_only")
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
        select(OAuthExchange)
        .where(
            OAuthExchange.code_hash == hash_auth_value(code),
            OAuthExchange.consumed_at.is_(None),
            OAuthExchange.expires_at > datetime.now(timezone.utc),
        )
        .with_for_update()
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


def normalize_recovery_code(code: str) -> str:
    return re.sub(r"[\s\-]", "", code).upper()


def _clean_totp_code(code: str) -> str:
    return re.sub(r"\s", "", code)


def _verify_totp(user: User, code) -> bool:
    if not isinstance(code, str) or not user.totp_secret_encrypted:
        return False
    secret = decrypt_totp_secret(
        user.totp_secret_encrypted,
        _totp_encryption_key(),
    )
    return pyotp.TOTP(secret).verify(_clean_totp_code(code), valid_window=1)


def _consume_recovery_code(session, user_id, raw_code: str) -> bool:
    candidates = {
        hash_auth_value(normalize_recovery_code(raw_code)),
        hash_auth_value(raw_code.strip()),
    }
    result = session.execute(
        update(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash.in_(candidates),
            MfaRecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(timezone.utc))
    )
    return result.rowcount == 1


def _oauth_error(reason: str):
    return redirect(
        f"{current_app.config['FRONTEND_URL']}/login?oauth_error={reason}"
    )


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
            + timedelta(minutes=current_app.config["MFA_CHALLENGE_MINUTES"]),
        )
    )
    session.commit()
    return jsonify(mfa_required=True, challenge_id=challenge), 200


def _totp_encryption_key() -> str:
    return current_app.config["TOTP_ENCRYPTION_KEY"]
