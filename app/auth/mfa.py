import base64
import hashlib
import secrets

from cryptography.fernet import Fernet


def hash_auth_value(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _fernet_key(secret: str) -> bytes:
    digest = hashlib.sha256(secret.encode()).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_totp_secret(secret: str, key: str) -> str:
    return Fernet(_fernet_key(key)).encrypt(secret.encode()).decode()


def decrypt_totp_secret(encrypted: str, key: str) -> str:
    return Fernet(_fernet_key(key)).decrypt(encrypted.encode()).decode()


def generate_recovery_codes(count: int = 10) -> list[str]:
    return [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(count)]
