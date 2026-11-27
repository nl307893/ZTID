import argon2
import bcrypt

password_hasher = argon2.PasswordHasher.from_parameters(
    argon2.profiles.RFC_9106_LOW_MEMORY
)


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        password_hasher.verify(password_hash, password)
        return True
    except argon2.exceptions.InvalidHashError:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except:
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return password_hasher.check_needs_rehash(password_hash)
    except:
        return True
