BLOCKED_PASSWORDS = frozenset(
    {
        "passwordpassword",
        "password123456789",
        "qwertyuiopasdfgh",
        "qwerty123456789",
        "123456789012345",
        "1234567890123456",
        "letmeinletmein",
        "adminadminadmin",
        "welcomehome1234",
        "changemechangeme",
        "iloveyouiloveyou",
        "monkeymonkey123",
    }
)

PASSWORD_ONLY_MIN_LENGTH = 15
MFA_MIN_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def password_policy_error(
    password: object,
    *,
    mfa_enabled: bool = False,
) -> str | None:
    if not isinstance(password, str):
        return "password must be a string"

    minimum_length = MFA_MIN_LENGTH if mfa_enabled else PASSWORD_ONLY_MIN_LENGTH
    if len(password) < minimum_length:
        return f"password must be at least {minimum_length} characters"

    if len(password) > MAX_PASSWORD_LENGTH:
        return f"password must be at most {MAX_PASSWORD_LENGTH} characters"

    if password.strip().casefold() in BLOCKED_PASSWORDS:
        return "password is too common or appears on the blocked-password list"

    return None
