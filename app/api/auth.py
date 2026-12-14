import hashlib
import hmac
import re
import secrets
import time
from datetime import UTC, datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

import click
import pyotp
import webauthn
from authlib.integrations.requests_client import OAuth2Session
from flask import Blueprint, current_app, jsonify, redirect, request
from flask.typing import ResponseReturnValue
from flask_limiter.util import get_remote_address
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    options_to_json_dict,
    parse_authentication_credential_json,
    parse_registration_credential_json,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidJSONStructure,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialHint,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.api.ticket_helpers import current_user_id
from app.auth.decorators import login_required
from app.auth.mfa import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    hash_auth_value,
)
from app.auth.password import hash_password, needs_rehash, verify_password
from app.auth.password_policy import MAX_PASSWORD_LENGTH, password_policy_error
from app.auth.service import (
    create_access_token,
    create_refresh_token,
    revoke_all_refresh_tokens,
    revoke_refresh_token,
    rotate_refresh_token,
)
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
    WebAuthnChallenge,
    WebAuthnChallengePurpose,
    WebAuthnCredential,
    WebAuthnCredType,
)

auth_bp = Blueprint("auth", __name__)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 12

MFA_MAX_ATTEMPTS = 5

MAX_ACTIVE_WEBAUTHN_CHALLENGES = 5  # per user and purpose
MAX_WEBAUTHN_CREDENTIALS = 10  # security keys per user
MAX_KEY_NAME_LENGTH = 64
MAX_EMAIL_LENGTH = 255
MAX_TOTP_CODE_LENGTH = 16
MAX_MFA_CODE_LENGTH = 64
MAX_CHALLENGE_ID_LENGTH = 128
MAX_OAUTH_STATE_LENGTH = 128
MAX_OAUTH_CALLBACK_CODE_LENGTH = 1024
MAX_OAUTH_EXCHANGE_CODE_LENGTH = 128

WEBAUTHN_SUPPORTED_PUB_KEY_ALGS = [
    COSEAlgorithmIdentifier.ML_DSA_44,
    COSEAlgorithmIdentifier.ML_DSA_65,
    COSEAlgorithmIdentifier.ML_DSA_87,
    # The default, probably insecure according to NSA, but the only universally supported algorithms
    COSEAlgorithmIdentifier.EDDSA,
    COSEAlgorithmIdentifier.ECDSA_SHA_256,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
]

WEBAUTHN_PARSE_ERRORS = (
    InvalidJSONStructure,
    InvalidRegistrationResponse,
    InvalidAuthenticationResponse,
    ValueError,
    KeyError,
    TypeError,
)


@auth_bp.record_once
def _validate_auth_config(state):
    config = state.app.config
    key = config.get("TOTP_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("TOTP_ENCRYPTION_KEY must be set (separate from SECRET_KEY)")
    if key == config.get("SECRET_KEY"):
        raise RuntimeError("TOTP_ENCRYPTION_KEY must differ from SECRET_KEY")


# --------------------------------------------------------------------------- #
# Rate-limit helpers (defined before the routes: used in decorators)
# --------------------------------------------------------------------------- #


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


def _user_rate_key() -> str:
    """Key for authenticated endpoints.

    Flask-Limiter checks limits in a before_request hook, i.e. possibly BEFORE
    @login_required has run, so current_user_id() may not be available yet.
    Fall back to a hash of the bearer token, then to the IP.
    """
    try:
        user_id = current_user_id()
    except Exception:
        user_id = None
    if user_id:
        return f"user:{user_id}"
    authorization = request.headers.get("Authorization", "")
    if authorization:
        return f"token:{hashlib.sha256(authorization.encode()).hexdigest()}"
    return f"ip:{get_remote_address()}"


def _is_failure(response) -> bool:
    return response.status_code >= 400


def _login_ip_counts(response) -> bool:
    """Per-IP: only failed logins count (credential stuffing).

    A shared office NAT must not be locked out by many valid logins.
    """
    return response.status_code == 401


def _login_account_counts(response) -> bool:
    """Per-account: failures AND successful password steps that open an MFA
    challenge. Otherwise someone who knows the password could create unlimited
    MfaChallenge rows (5 TOTP attempts each) without ever hitting the limit.
    """
    if response.status_code == 401:
        return True
    if response.status_code == 200:
        body = response.get_json(silent=True)
        return isinstance(body, dict) and body.get("mfa_required") is True
    return False


def _reauth_limit():
    """Limits password / MFA-code guessing on sensitive authenticated endpoints."""
    return limiter.limit(
        "10 per 15 minutes",
        key_func=_user_rate_key,
        deduct_when=lambda response: response.status_code == 401,
    )


# --------------------------------------------------------------------------- #
# Register / password login
# --------------------------------------------------------------------------- #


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
    if not isinstance(email, str):
        return jsonify(error="invalid email"), 400
    email = email.strip().lower()
    if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
        return jsonify(error="invalid email"), 400
    password_error = password_policy_error(password)
    if password_error:
        return jsonify(error=password_error), 400
    if (first_name and len(first_name) > 100) or (last_name and len(last_name) > 100):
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
@limiter.limit("20 per 15 minutes", deduct_when=_login_ip_counts)
@limiter.limit(
    "10 per 15 minutes",
    key_func=_login_account_key,
    deduct_when=_login_account_counts,
)
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="request body must be an object"), 400
    email = data.get("email")
    password = data.get("password")
    if (
        not isinstance(email, str)
        or not isinstance(password, str)
        or len(email.strip()) > MAX_EMAIL_LENGTH
        or len(password) > MAX_PASSWORD_LENGTH
    ):
        return jsonify(error="Invalid credentials"), 401

    session = get_session()
    user = session.scalar(select(User).where(User.email == email.strip().lower()))
    if (
        user is None
        or user.password_hash is None
        or not verify_password(password, user.password_hash)
    ):
        return jsonify(error="Invalid credentials"), 401
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        session.commit()
    if _user_has_mfa(session, user):
        return _mfa_challenge(user)
    return _tokens(user)


@auth_bp.post("/login/mfa")
@limiter.limit("30 per 15 minutes", deduct_when=_is_failure)
def login_mfa():
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    challenge_value = data.get("challenge_id")
    code = data.get("code")
    if not isinstance(challenge_value, str) or not isinstance(code, str):
        return _error("challenge_id and code are required", 400)
    if (
        len(challenge_value) > MAX_CHALLENGE_ID_LENGTH
        or len(code) > MAX_MFA_CODE_LENGTH
    ):
        return _error("challenge_id or code too long", 400)

    session = get_session()
    mfa_challenge, error = _lock_mfa_challenge(session, challenge_value)
    if error is not None:
        return error

    mfa_challenge.attempts += 1
    user = session.get(User, mfa_challenge.user_id)
    valid = False
    used_recovery_code = False
    if user is not None:
        # TOTP first; recovery codes work for every user with MFA,
        # including those who only have a security key.
        valid, used_recovery_code = _verify_second_factor_code(session, user, code)
    if not valid:
        return _commit_and_fail(session, "Invalid MFA code", 401)

    mfa_challenge.consumed_at = _utcnow()
    if used_recovery_code:
        revoke_all_refresh_tokens(user.id)
    session.commit()
    return _tokens(user)


# --------------------------------------------------------------------------- #
# TOTP
# --------------------------------------------------------------------------- #


@auth_bp.post("/mfa/totp/setup")
@login_required
@_reauth_limit()
def totp_setup():
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404
    if user.totp_enabled is True:
        return jsonify(error="MFA is already enabled"), 400
    # Adding a factor to an account that already has MFA (e.g. a security key)
    # needs proof of an existing credential.
    if _user_has_mfa(session, user) and not _reauthenticate(session, user, data):
        return _reauth_required(user)

    secret = pyotp.random_base32()
    user.totp_last_used_step = None  # new secret -> fresh counter history
    user.totp_secret_encrypted = encrypt_totp_secret(
        secret,
        _totp_encryption_key(),
    )
    session.commit()
    provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.email,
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
    if user is None or not user.totp_secret_encrypted or not isinstance(code, str):
        return jsonify(error="Start MFA setup first"), 400
    if len(code) > MAX_TOTP_CODE_LENGTH:
        return jsonify(error="Invalid TOTP code"), 400
    secret = decrypt_totp_secret(
        user.totp_secret_encrypted,
        _totp_encryption_key(),
    )
    step = _match_totp_step(secret, code)
    if step is None or (
        user.totp_last_used_step is not None and step <= user.totp_last_used_step
    ):
        return jsonify(error="Invalid TOTP code"), 400

    had_mfa = _user_has_mfa(session, user)  # evaluate BEFORE enabling TOTP
    user.totp_enabled = True
    user.totp_last_used_step = step  # the confirmation code cannot be replayed at login
    user.mfa_enabled_at = user.mfa_enabled_at or _utcnow()
    # Recovery codes belong to "MFA as a whole": issued with the first factor only.
    recovery_codes = None if had_mfa else _issue_recovery_codes(session, user)
    session.commit()
    return jsonify(recovery_codes=recovery_codes)


@auth_bp.post("/mfa/totp/disable")
@login_required
@_reauth_limit()
def totp_disable():
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return jsonify(error="User not found"), 404
    if not _reauthenticate(session, user, data):
        return _reauth_required(user)

    user.totp_enabled = False
    user.totp_secret_encrypted = None
    user.totp_last_used_step = None
    # Recovery codes / mfa_enabled_at are cleared only if no other factor remains.
    _clear_mfa_if_no_factors(session, user)
    revoke_all_refresh_tokens(user.id)
    session.commit()
    return "", 204


# --------------------------------------------------------------------------- #
# WebAuthn: registration
# --------------------------------------------------------------------------- #


@auth_bp.post("/mfa/webauthn/options")  # POST: it writes a challenge to the DB
@login_required
@_reauth_limit()
@limiter.limit("20 per hour", key_func=_user_rate_key)
def mfa_webauthn_create_options() -> ResponseReturnValue:
    return webauthn_create_options(WebAuthnCredType.MFA)


@auth_bp.post("/mfa/webauthn")
@login_required
@limiter.limit("20 per hour", key_func=_user_rate_key)
def mfa_webauthn_create() -> ResponseReturnValue:
    had_mfa, webauthn_credential, session, user = webauthn_create(WebAuthnCredType.MFA)
    recovery_codes: list[str] | None = None
    if not had_mfa:
        # First MFA factor: switch MFA on and issue recovery codes.
        user.mfa_enabled_at = _utcnow()
        recovery_codes = _issue_recovery_codes(session, user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        return _error("Credential already registered", 409)
    return jsonify(
        recovery_codes=recovery_codes,
        credential=_serialize_credential(webauthn_credential),
    )


# --------------------------------------------------------------------------- #
# WebAuthn: key management
# --------------------------------------------------------------------------- #


@auth_bp.get("/mfa/webauthn")
@login_required
def mfa_webauthn_list() -> ResponseReturnValue:
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return _error("User not found", 404)
    credentials = user.webauthn_credentials
    icons = session.execute(
        select(KnownAuthenticators.aaguid, KnownAuthenticators.icon)
        .join(
            WebAuthnCredential, WebAuthnCredential.aaguid == KnownAuthenticators.aaguid
        )
        .where(WebAuthnCredential.user_id == user.id, KnownAuthenticators.icon != None)
        .distinct()
    )
    return jsonify(
        credentials=[_serialize_credential(c) for c in credentials],
        totp_enabled=user.totp_enabled is True,
        icons={str(aaguid): icon for aaguid, icon in icons},
    )


@auth_bp.patch("/mfa/webauthn/<credential_id>")
@login_required
def mfa_webauthn_rename(credential_id: str) -> ResponseReturnValue:
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    try:
        name = _key_name(data.get("name"))
    except ValueError:
        return _error(f"name must be at most {MAX_KEY_NAME_LENGTH} characters", 400)
    if not name:
        return _error("name is required", 400)

    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return _error("User not found", 404)
    credential = _find_credential(session, user.id, credential_id)
    if credential is None:
        return _error("Security key not found", 404)
    credential.name = name
    session.commit()
    return jsonify(credential=_serialize_credential(credential))


@auth_bp.delete("/mfa/webauthn/<credential_id>")
@login_required
@_reauth_limit()
def mfa_webauthn_delete(credential_id: str) -> ResponseReturnValue:
    # Needs {"password": ...} or {"code": ...} in the JSON body.
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return _error("User not found", 404)
    credential = _find_credential(session, user.id, credential_id)
    if credential is None:
        return _error("Security key not found", 404)
    if not _reauthenticate(session, user, data):
        return _reauth_required(user)

    session.delete(credential)
    session.flush()
    mfa_disabled = _clear_mfa_if_no_factors(session, user)
    # Removing a factor may be a reaction to compromise -> kill other sessions.
    revoke_all_refresh_tokens(user.id)
    session.commit()
    return jsonify(deleted=True, mfa_disabled=mfa_disabled)


# --------------------------------------------------------------------------- #
# WebAuthn: login (second factor)
# --------------------------------------------------------------------------- #


@auth_bp.post("/login/mfa/webauthn/options")
@limiter.limit("30 per 15 minutes")
def mfa_webauthn_verify_option() -> ResponseReturnValue:
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    challenge_value = data.get("challenge_id")
    if not isinstance(challenge_value, str):
        return _error("challenge_id is required", 400)
    if len(challenge_value) > MAX_CHALLENGE_ID_LENGTH:
        return _error("challenge_id too long", 400)

    session = get_session()
    mfa_challenge, error = _lock_mfa_challenge(session, challenge_value)
    if error is not None:
        return error

    user = session.get(User, mfa_challenge.user_id)
    if user is None:
        return _error("User not found", 404)

    credentials = _user_credentials(session, user.id, WebAuthnCredType.MFA)
    if not credentials:
        # Empty allow_credentials would let the browser offer any discoverable key.
        return _error("No security key registered", 400)

    options = webauthn.generate_authentication_options(
        rp_id=current_app.config["DOMAIN"],
        allow_credentials=[_descriptor(c) for c in credentials],
        user_verification=UserVerificationRequirement.DISCOURAGED,
    )
    webauthn_challenge_id = _store_webauthn_challenge(
        session,
        user.id,
        WebAuthnChallengePurpose.AUTHENTICATE,
        options.challenge,
        mfa_challenge_id=mfa_challenge.id,
    )
    session.commit()
    return jsonify(
        webauthn_challenge_id=webauthn_challenge_id,
        options=options_to_json_dict(options),
    )


@auth_bp.post("/login/mfa/webauthn")
@limiter.limit("30 per 15 minutes", deduct_when=_is_failure)
def mfa_webauthn_verify() -> ResponseReturnValue:
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    mfa_challenge_value = data.get("challenge_id")
    webauthn_challenge_id = _parse_uuid(data.get("webauthn_challenge_id"))
    credential_json = data.get("credential")
    if (
        not isinstance(mfa_challenge_value, str)
        or webauthn_challenge_id is None
        or not isinstance(credential_json, dict)
    ):
        return _error(
            "challenge_id, webauthn_challenge_id and credential are required", 400
        )
    if len(mfa_challenge_value) > MAX_CHALLENGE_ID_LENGTH:
        return _error("challenge_id too long", 400)

    session = get_session()
    mfa_challenge, error = _lock_mfa_challenge(session, mfa_challenge_value)
    if error is not None:
        return error

    mfa_challenge.attempts += 1
    user = session.get(User, mfa_challenge.user_id)
    if user is None:
        return _commit_and_fail(session, "User not found", 404)

    # The WebAuthn challenge must belong to THIS MFA challenge and purpose.
    expected_challenge = _consume_webauthn_challenge(
        session,
        webauthn_challenge_id,
        user.id,
        WebAuthnChallengePurpose.AUTHENTICATE,
        mfa_challenge_id=mfa_challenge.id,
    )
    # Persist the attempt + the deleted challenge even if verification fails.
    session.commit()
    if expected_challenge is None:
        return _error("Invalid or expired challenge", 401)

    try:
        credential = parse_authentication_credential_json(credential_json)
    except WEBAUTHN_PARSE_ERRORS:
        return _error("Invalid credential", 400)

    saved_credential = session.scalar(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == credential.raw_id,
            WebAuthnCredential.user_id == user.id,
            WebAuthnCredential.type == WebAuthnCredType.MFA,
        )
    )
    if saved_credential is None:
        return _error("Credential is not registered", 401)

    try:
        verification = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=current_app.config["DOMAIN"],
            expected_origin=current_app.config["FRONTEND_URL"],
            credential_public_key=saved_credential.credential_public_key,
            credential_current_sign_count=saved_credential.sign_count,
            require_user_verification=False,
        )
    except Exception:
        current_app.logger.warning("WebAuthn authentication failed", exc_info=True)
        return _error("Authentication failed", 401)

    now = _utcnow()
    saved_credential.sign_count = verification.new_sign_count
    saved_credential.device_type = verification.credential_device_type
    saved_credential.backed_up = verification.credential_backed_up
    saved_credential.last_used = now
    mfa_challenge.consumed_at = now  # the MfaChallenge, not the WebAuthn one
    session.commit()
    return _tokens(user)


# --------------------------------------------------------------------------- #
# WebAuthn - passkeys (creation)
# --------------------------------------------------------------------------- #


@auth_bp.post("/webauthn/login/create/options")
@login_required
@_reauth_limit()
@limiter.limit("20 per hour", key_func=_user_rate_key)
def login_webauthn_create_options() -> ResponseReturnValue:
    return webauthn_create_options(WebAuthnCredType.PASSKEY)


@auth_bp.post("/webauthn/login/create")
@login_required
@limiter.limit("20 per hour", key_func=_user_rate_key)
def login_webauthn_create() -> ResponseReturnValue:
    webauthn_credential, session = webauthn_create(WebAuthnCredType.PASSKEY)[1:3]
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        return _error("Credential already registered", 409)
    return jsonify(credential=_serialize_credential(webauthn_credential))


@auth_bp.post("/login/webauthn/options")
@limiter.limit("30 per 15 minutes")
def login_webauthn_verify_option() -> ResponseReturnValue:
    session = get_session()

    options = webauthn.generate_authentication_options(
        rp_id=current_app.config["DOMAIN"],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    webauthn_challenge_id = _store_webauthn_challenge(
        session,
        None,
        WebAuthnChallengePurpose.AUTHENTICATE,
        options.challenge,
        type=WebAuthnCredType.PASSKEY,
    )
    session.commit()
    return jsonify(
        webauthn_challenge_id=webauthn_challenge_id,
        options=options_to_json_dict(options),
    )


@auth_bp.post("/login/webauthn")
@limiter.limit("30 per 15 minutes", deduct_when=_is_failure)
def login_webauthn_verify() -> ResponseReturnValue:
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    webauthn_challenge_id = _parse_uuid(data.get("webauthn_challenge_id"))
    credential_json = data.get("credential")
    if webauthn_challenge_id is None or not isinstance(credential_json, dict):
        return _error("webauthn_challenge_id and credential are required", 400)

    session = get_session()

    # The WebAuthn challenge must not have a user.
    expected_challenge = _consume_webauthn_challenge(
        session,
        webauthn_challenge_id,
        None,
        WebAuthnChallengePurpose.AUTHENTICATE,
        type=WebAuthnCredType.PASSKEY,
    )
    # Delete the challenge even if verification fails.
    session.commit()
    if expected_challenge is None:
        return _error("Invalid or expired challenge", 401)

    try:
        credential = parse_authentication_credential_json(credential_json)
    except WEBAUTHN_PARSE_ERRORS:
        return _error("Invalid credential", 400)

    saved_credential = session.scalar(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == credential.raw_id,
            WebAuthnCredential.type == WebAuthnCredType.PASSKEY,
        )
    )
    if saved_credential is None:
        return _error("Credential is not registered", 401)

    try:
        verification = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=current_app.config["DOMAIN"],
            expected_origin=current_app.config["FRONTEND_URL"],
            credential_public_key=saved_credential.credential_public_key,
            credential_current_sign_count=saved_credential.sign_count,
            require_user_verification=True,
        )
    except Exception:
        current_app.logger.warning("WebAuthn authentication failed", exc_info=True)
        return _error("Authentication failed", 401)

    saved_credential.sign_count = verification.new_sign_count
    saved_credential.device_type = verification.credential_device_type
    saved_credential.backed_up = verification.credential_backed_up
    saved_credential.last_used = _utcnow()
    session.commit()
    return _tokens(saved_credential.user)


# --------------------------------------------------------------------------- #
# Google OAuth
# --------------------------------------------------------------------------- #


@auth_bp.get("/google/start")
@limiter.limit("20 per 15 minutes")
def google_start():

    client_id = current_app.config["GOOGLE_CLIENT_ID"]
    client_secret = current_app.config["GOOGLE_CLIENT_SECRET"]
    redirect_uri = current_app.config["GOOGLE_REDIRECT_URI"]
    if not client_id or not client_secret:
        return jsonify(error="Google OAuth is not configured"), 503

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    browser_binding = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    session = get_session()
    session.add(
        OAuthState(
            state_hash=hash_auth_value(state),
            nonce_hash=hash_auth_value(nonce),
            browser_binding_hash=hash_auth_value(browser_binding),
            code_verifier=code_verifier,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    )
    session.commit()

    google = OAuth2Session(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        scope=["openid", "email", "profile"],
        code_challenge_method="S256",
    )
    authorization_url, _ = google.create_authorization_url(
        "https://accounts.google.com/o/oauth2/v2/auth",
        state=state,
        nonce=nonce,
        code_verifier=code_verifier,
        prompt="select_account",
    )
    response = redirect(authorization_url)

    response.set_cookie(
        key=f"oauth_tx_{state}",
        value=browser_binding,
        max_age=600,
        httponly=True,
        secure=True,
        samesite="Lax",
        path="/",
    )

    return response


@auth_bp.get("/google/callback")
@limiter.limit("30 per 15 minutes")
def google_callback():
    state = request.args.get("state")
    code = request.args.get("code")
    if not state or not code:
        return _oauth_error("cancelled")
    if (
        len(state) > MAX_OAUTH_STATE_LENGTH
        or len(code) > MAX_OAUTH_CALLBACK_CODE_LENGTH
    ):
        return _oauth_error("invalid_state")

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

    cookie_name = f"oauth_tx_{state}"
    browser_binding = request.cookies.get(cookie_name)

    if not browser_binding or not hmac.compare_digest(
        oauth_state.browser_binding_hash,
        hash_auth_value(browser_binding),
    ):
        return _oauth_error("invalid_state")

    google = OAuth2Session(
        client_id=current_app.config["GOOGLE_CLIENT_ID"],
        client_secret=current_app.config["GOOGLE_CLIENT_SECRET"],
        redirect_uri=current_app.config["GOOGLE_REDIRECT_URI"],
        code_challenge_method="S256",
    )
    try:
        token = google.fetch_token(
            "https://oauth2.googleapis.com/token",
            code=code,
            code_verifier=oauth_state.code_verifier,
        )
        claims = id_token.verify_oauth2_token(
            token["id_token"],
            google_requests.Request(),
            current_app.config["GOOGLE_CLIENT_ID"],
            clock_skew_in_seconds=10,
        )
    except Exception:
        current_app.logger.warning(
            "Google OAuth token exchange/verification failed", exc_info=True
        )
        oauth_state.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return _oauth_error("invalid_token")

    nonce_hash = hash_auth_value(str(claims.get("nonce", "")))
    if not oauth_state.nonce_hash or not hmac.compare_digest(
        nonce_hash, oauth_state.nonce_hash
    ):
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
    response = redirect(
        f"{current_app.config['FRONTEND_URL']}/oauth/callback?code={exchange_code}"
    )

    response.delete_cookie(
        cookie_name,
        path="/",
        secure=True,
        httponly=True,
        samesite="Lax",
    )

    return response


@auth_bp.post("/google/exchange")
@limiter.limit("30 per 15 minutes", deduct_when=_is_failure)
def google_exchange():
    data = request.get_json(silent=True) or {}
    code = data.get("code") if isinstance(data, dict) else None
    if not isinstance(code, str):
        return jsonify(error="code is required"), 400
    if not code or len(code) > MAX_OAUTH_EXCHANGE_CODE_LENGTH:
        return jsonify(error="Invalid or expired OAuth code"), 401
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
    if _user_has_mfa(session, user):
        return _mfa_challenge(user)
    return _tokens(user)


# --------------------------------------------------------------------------- #
# Refresh / logout
# --------------------------------------------------------------------------- #


@auth_bp.post("/refresh")
def refresh():
    token = (request.get_json(silent=True) or {}).get("refresh_token", "")
    try:
        row, new_refresh_token = rotate_refresh_token(token)
    except ValueError:
        return jsonify(error="Invalid refresh token"), 401
    return jsonify(
        access_token=create_access_token(row.id, row.role),
        refresh_token=new_refresh_token,
        # Bandit B106: "Bearer" is the OAuth token type, not a password.
        token_type="Bearer",  # nosec B106
    )


@auth_bp.post("/logout")
def logout():
    token = (request.get_json(silent=True) or {}).get("refresh_token", "")
    revoke_refresh_token(token)
    return "", 204


# --------------------------------------------------------------------------- #
# Shared WebAuthn request logic to avoid MFA/Passkey duplication
# --------------------------------------------------------------------------- #


def webauthn_create_options(type: WebAuthnCredType) -> ResponseReturnValue:
    data = _json_object()
    if data is None:
        return _error("request body must be an object", 400)
    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return _error("User not found", 404)

    credentials = _user_credentials(session, user.id, type=type)
    if len(credentials) >= MAX_WEBAUTHN_CREDENTIALS:
        return _error(f"Too many {_cred_name(type)}s registered", 409)
    # MFA already on -> adding a key requires password or an existing factor.
    # TODO: Ask why reauthentication is not required for initial MFA setup.
    reauth_success = _reauthenticate(session, user, data)
    if (
        type == WebAuthnCredType.PASSKEY or _user_has_mfa(session, user)
    ) and not reauth_success:
        return _reauth_required(user)

    hints: list[PublicKeyCredentialHint] | None = None
    match type:
        case WebAuthnCredType.PASSKEY:
            authenticator_selection = AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            )
        case WebAuthnCredType.MFA:
            authenticator_selection = AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM,
                resident_key=ResidentKeyRequirement.DISCOURAGED,
                user_verification=UserVerificationRequirement.DISCOURAGED,
            )
            hints = [
                PublicKeyCredentialHint.SECURITY_KEY,
                PublicKeyCredentialHint.HYBRID,
            ]

    registration_options = webauthn.generate_registration_options(
        rp_id=current_app.config["DOMAIN"],
        rp_name="Service desk",
        user_name=user.email,
        user_id=user.id.bytes,
        user_display_name=user.display_name,
        attestation=AttestationConveyancePreference.INDIRECT,
        authenticator_selection=authenticator_selection,
        exclude_credentials=[_descriptor(c) for c in credentials],
        hints=hints,
        supported_pub_key_algs=WEBAUTHN_SUPPORTED_PUB_KEY_ALGS,
    )
    webauthn_challenge_id = _store_webauthn_challenge(
        session,
        user.id,
        WebAuthnChallengePurpose.REGISTER,
        registration_options.challenge,
        type=type,
    )
    session.commit()
    return jsonify(
        webauthn_challenge_id=webauthn_challenge_id,
        options=options_to_json_dict(registration_options),
    )


def webauthn_create(
    type: WebAuthnCredType,
) -> tuple[bool, WebAuthnCredential, Session, User]:
    data = _json_object()
    if data is None:
        return _error("Bad request", 400)
    challenge_id = _parse_uuid(data.get("webauthn_challenge_id"))
    credential_json = data.get("credential")
    if challenge_id is None or not isinstance(credential_json, dict):
        return _error("Bad request", 400)
    try:
        requested_name = _key_name(data.get("name"))
    except ValueError:
        return _error(f"name must be at most {MAX_KEY_NAME_LENGTH} characters", 400)

    session = get_session()
    user = session.get(User, current_user_id())
    if user is None:
        return _error("User not found", 404)

    expected_challenge = _consume_webauthn_challenge(
        session, challenge_id, user.id, WebAuthnChallengePurpose.REGISTER, type=type
    )
    session.commit()  # Commit immediately to prevent reuse
    if expected_challenge is None:
        return _error("Invalid or expired challenge", 401)

    if _credential_count(session, user.id, type) >= MAX_WEBAUTHN_CREDENTIALS:
        return _error(f"Too many {_cred_name(type)}s registered", 409)

    try:
        credential = parse_registration_credential_json(credential_json)
    except WEBAUTHN_PARSE_ERRORS:
        return _error("Invalid credential", 400)

    try:
        verification = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=current_app.config["DOMAIN"],
            expected_origin=current_app.config["FRONTEND_URL"],
            require_user_verification=(type == WebAuthnCredType.PASSKEY),
            supported_pub_key_algs=WEBAUTHN_SUPPORTED_PUB_KEY_ALGS,
        )
    except Exception:
        current_app.logger.warning(
            f"{_cred_name(type).capitalize()} registration failed", exc_info=True
        )
        return _error("Registration verification failed", 401)

    aaguid = UUID(verification.aaguid)
    default_name = session.scalar(
        select(KnownAuthenticators.friendly_name).where(
            KnownAuthenticators.aaguid == aaguid
        )
    )

    had_mfa = _user_has_mfa(session, user)  # evaluate BEFORE adding the key
    webauthn_credential = WebAuthnCredential(
        credential_id=verification.credential_id,
        user_id=user.id,
        credential_public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
        name=requested_name or default_name or "Unknown",
        aaguid=aaguid,
        transports=credential.response.transports,
        device_type=verification.credential_device_type,
        backed_up=verification.credential_backed_up,
        type=type,
    )
    session.add(webauthn_credential)
    return had_mfa, webauthn_credential, session, user


# --------------------------------------------------------------------------- #
# Maintenance: `flask auth cleanup` (run from cron, e.g. every 10 minutes)
# --------------------------------------------------------------------------- #


@auth_bp.cli.command("cleanup")
def cleanup_command():
    """Delete expired WebAuthn / MFA / OAuth challenge rows."""
    session = get_session()
    now = _utcnow()
    stale = now - timedelta(days=1)
    removed = {
        "webauthn_challenges": session.execute(
            delete(WebAuthnChallenge).where(
                WebAuthnChallenge.created_at < _webauthn_cutoff()
            )
        ).rowcount,
        "mfa_challenges": session.execute(
            delete(MfaChallenge).where(MfaChallenge.expires_at < stale)
        ).rowcount,
        "oauth_states": session.execute(
            delete(OAuthState).where(OAuthState.expires_at < stale)
        ).rowcount,
        "oauth_exchanges": session.execute(
            delete(OAuthExchange).where(OAuthExchange.expires_at < stale)
        ).rowcount,
    }
    session.commit()
    click.echo(", ".join(f"{name}={count}" for name, count in removed.items()))


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _error(message: str, status: int):
    return jsonify(error=message), status


def _commit_and_fail(session, message: str, status: int):
    session.commit()
    return _error(message, status)


def _json_object() -> dict | None:
    """Parsed JSON object; {} for an empty body; None if the body is not an object."""
    data = request.get_json(silent=True)
    if data is None:
        return {}
    return data if isinstance(data, dict) else None


def _parse_uuid(value) -> UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return UUID(value)
    except ValueError:
        return None


def normalize_recovery_code(code: str) -> str:
    return re.sub(r"[\s\-]", "", code).upper()


def _clean_totp_code(code: str) -> str:
    return re.sub(r"\s", "", code)


TOTP_WINDOW = 1  # accept previous, current and next 30 s step (clock skew)


def _match_totp_step(secret: str, code: str) -> int | None:
    """Time step the code belongs to, or None. Checks every step (no early exit)."""
    if len(code) > MAX_TOTP_CODE_LENGTH:
        return None
    code = _clean_totp_code(code).encode()
    totp = pyotp.TOTP(secret)
    current_step = int(time.time()) // totp.interval
    matched = None
    for step in range(current_step - TOTP_WINDOW, current_step + TOTP_WINDOW + 1):
        # bytes: compare_digest raises TypeError on non-ASCII str
        if hmac.compare_digest(totp.at(step * totp.interval).encode(), code):
            matched = step
    return matched


def _verify_totp(session: Session, user: User, code) -> bool:
    """Valid code AND a step newer than the last accepted one (replay protection)."""
    if (
        user.totp_enabled is not True  # a pending (unconfirmed) secret proves nothing
        or not isinstance(code, str)
        or not user.totp_secret_encrypted
    ):
        return False
    secret = decrypt_totp_secret(
        user.totp_secret_encrypted,
        _totp_encryption_key(),
    )
    step = _match_totp_step(secret, code)
    if step is None:
        return False
    # Atomic compare-and-set: of two parallel requests with the same code
    # exactly one updates the row. The caller commits.
    result = session.execute(
        update(User)
        .where(
            User.id == user.id,
            or_(User.totp_last_used_step.is_(None), User.totp_last_used_step < step),
        )
        .values(totp_last_used_step=step)
    )
    return result.rowcount == 1


def _consume_recovery_code(session: Session, user_id, raw_code: str) -> bool:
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


def _verify_second_factor_code(session: Session, user: User, code) -> tuple[bool, bool]:
    """Returns (valid, used_recovery_code)."""
    if not isinstance(code, str) or len(code) > 64:
        return False, False
    if _verify_totp(session, user, code):
        return True, False
    if _consume_recovery_code(session, user.id, code):
        return True, True
    return False, False


def _reauthenticate(session: Session, user: User, data: dict) -> bool:
    """Password, or an existing factor (TOTP / recovery code).

    May change state (rehash, consumed recovery code) -> the caller commits.
    """
    password = data.get("password")
    if (
        user.password_hash is not None
        and isinstance(password, str)
        and len(password) <= MAX_PASSWORD_LENGTH
        and verify_password(password, user.password_hash)
    ):
        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)
        return True
    valid, _ = _verify_second_factor_code(session, user, data.get("code"))
    return valid


def _reauth_required(user: User):
    message = (
        "Password or MFA code required"
        if user.password_hash is not None
        else "MFA code required"
    )
    return _error(message, 401)


def _credential_count(
    session: Session, user_id, type: WebAuthnCredType = WebAuthnCredType.MFA
) -> int:
    return (
        session.scalar(
            select(func.count())
            .select_from(WebAuthnCredential)
            .where(
                WebAuthnCredential.user_id == user_id, WebAuthnCredential.type == type
            )
        )
        or 0
    )


def _user_credentials(
    session: Session, user_id: UUID, type: WebAuthnCredType
) -> list[WebAuthnCredential]:
    return list(
        session.scalars(
            select(WebAuthnCredential).where(
                WebAuthnCredential.user_id == user_id, WebAuthnCredential.type == type
            )
        )
    )


def _user_has_mfa(session: Session, user: User) -> bool:
    return user.totp_enabled is True or _credential_count(session, user.id) > 0


def _mfa_methods(session: Session, user: User) -> list[str]:
    methods = []
    if user.totp_enabled is True:
        methods.append("totp")
    if _credential_count(session, user.id) > 0:
        methods.append("webauthn")
    return methods


def _issue_recovery_codes(session: Session, user: User) -> list[str]:
    session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    recovery_codes = generate_recovery_codes()
    for recovery_code in recovery_codes:
        session.add(
            MfaRecoveryCode(
                user_id=user.id,
                code_hash=hash_auth_value(normalize_recovery_code(recovery_code)),
            )
        )
    return recovery_codes


def _clear_mfa_if_no_factors(session, user: User) -> bool:
    """After removing a factor: if none is left, MFA is off -> drop recovery codes."""
    if user.totp_enabled is True or _credential_count(session, user.id) > 0:
        return False
    user.mfa_enabled_at = None
    session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    return True


def _lock_mfa_challenge(session, challenge_value: str):
    """Returns (challenge, None) or (None, error_response)."""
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
        return None, _error("Invalid or expired MFA challenge", 401)
    if challenge.attempts >= MFA_MAX_ATTEMPTS:
        challenge.consumed_at = datetime.now(timezone.utc)
        session.commit()
        return None, _error("MFA challenge locked", 423)
    return challenge, None


# --- WebAuthn helpers ---


def _webauthn_cutoff() -> datetime:
    return _utcnow() - timedelta(minutes=current_app.config["MFA_CHALLENGE_MINUTES"])


def _store_webauthn_challenge(
    session: Session,
    user_id: Optional[UUID],
    purpose: WebAuthnChallengePurpose,
    challenge: bytes,
    mfa_challenge_id=None,
    type: WebAuthnCredType = WebAuthnCredType.MFA,
) -> UUID:
    """Create a challenge, keeping the number of active ones bounded."""
    # 1) drop this user's expired challenges
    session.execute(
        delete(WebAuthnChallenge).where(
            WebAuthnChallenge.user_id == user_id,
            WebAuthnChallenge.created_at < _webauthn_cutoff(),
        )
    )
    # 2) one login challenge per MfaChallenge: a new one replaces the old one
    if mfa_challenge_id is not None:
        session.execute(
            delete(WebAuthnChallenge).where(
                WebAuthnChallenge.mfa_challenge_id == mfa_challenge_id
            )
        )
    # 3) per-user cap: evict the oldest, keep the newest (MAX - 1) + the new one
    if user_id is not None:
        overflow = session.scalars(
            select(WebAuthnChallenge.challenge_id)
            .where(
                WebAuthnChallenge.user_id == user_id,
                WebAuthnChallenge.purpose == purpose,
            )
            .order_by(WebAuthnChallenge.created_at.desc())
            .offset(MAX_ACTIVE_WEBAUTHN_CHALLENGES - 1)
        ).all()
        if overflow:
            session.execute(
                delete(WebAuthnChallenge).where(
                    WebAuthnChallenge.challenge_id.in_(overflow)
                )
            )

    row = WebAuthnChallenge(
        user_id=user_id,
        purpose=purpose,
        challenge=challenge,
        mfa_challenge_id=mfa_challenge_id,
        type=type,
    )
    session.add(row)
    session.flush()
    return row.challenge_id


def _consume_webauthn_challenge(
    session: Session,
    challenge_id: UUID,
    user_id: Optional[UUID],
    purpose: WebAuthnChallengePurpose,
    mfa_challenge_id: Optional[UUID] = None,
    type: WebAuthnCredType = WebAuthnCredType.MFA,
) -> bytes | None:
    """Atomically delete and return a challenge (single use).

    One DELETE ... RETURNING: of two parallel requests only one gets the row.
    Expiry is evaluated in SQL (no naive/aware datetime problems in Python).
    The row is deleted even if it was expired. The caller must commit.
    """
    conditions = [
        WebAuthnChallenge.challenge_id == challenge_id,
        WebAuthnChallenge.user_id == user_id,
        WebAuthnChallenge.purpose == purpose,
        WebAuthnChallenge.type == type,
    ]
    if mfa_challenge_id is not None:
        conditions.append(WebAuthnChallenge.mfa_challenge_id == mfa_challenge_id)
    row = session.execute(
        delete(WebAuthnChallenge)
        .where(*conditions)
        .returning(
            WebAuthnChallenge.challenge,
            (WebAuthnChallenge.created_at >= _webauthn_cutoff()).label("fresh"),
        )
    ).one_or_none()
    if row is None or not row.fresh:
        return None
    return row.challenge


def _descriptor(credential: WebAuthnCredential) -> PublicKeyCredentialDescriptor:
    return PublicKeyCredentialDescriptor(
        id=credential.credential_id,
        transports=credential.transports or [],
    )


def _key_name(value) -> str | None:
    """None / empty -> None. Raises ValueError when invalid."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("name must be a string")
    value = value.strip()
    if len(value) > MAX_KEY_NAME_LENGTH:
        raise ValueError("name too long")
    return value or None


def _find_credential(
    session: Session, user_id, encoded_id: str
) -> WebAuthnCredential | None:
    try:
        raw_id = base64url_to_bytes(encoded_id)
    except ValueError:
        return None
    return session.scalar(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == raw_id,
            WebAuthnCredential.user_id == user_id,
        )
    )


def _serialize_credential(credential: WebAuthnCredential) -> dict:
    return {
        "id": bytes_to_base64url(credential.credential_id),
        "name": credential.name,
        "device_type": credential.device_type,
        "backed_up": credential.backed_up,
        "transports": credential.transports or [],
        "last_used": credential.last_used,
        "registered_at": credential.registered_at,
        "aaguid": str(credential.aaguid),
        "type": credential.type,
    }


def _cred_name(type: WebAuthnCredType) -> str:
    match type:
        case WebAuthnCredType.MFA:
            return "security key"
        case WebAuthnCredType.PASSKEY:
            return "passkey"
        case _:
            raise NotImplementedError(f"Not implemented for {type}")


# --- misc ---


def _oauth_error(reason: str):
    return redirect(f"{current_app.config['FRONTEND_URL']}/login?oauth_error={reason}")


def _tokens(user: User) -> ResponseReturnValue:
    return jsonify(
        access_token=create_access_token(user.id, user.role),
        refresh_token=create_refresh_token(user.id),
        # Bandit B106: "Bearer" is the OAuth token type, not a password.
        token_type="Bearer",  # nosec B106
    )


def _mfa_challenge(user: User) -> tuple:
    challenge = secrets.token_urlsafe(32)
    session = get_session()
    methods = _mfa_methods(session, user)
    session.add(
        MfaChallenge(
            user_id=user.id,
            challenge_hash=hash_auth_value(challenge),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=current_app.config["MFA_CHALLENGE_MINUTES"]),
        )
    )
    session.commit()
    return jsonify(mfa_required=True, challenge_id=challenge, methods=methods), 200


def _totp_encryption_key() -> str:
    return current_app.config["TOTP_ENCRYPTION_KEY"]
