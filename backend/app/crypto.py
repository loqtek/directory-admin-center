"""Secret handling.

* ``at_rest`` encrypts secrets stored in the SQLite database (service account
  password, SSH passwords/keys). The key comes from APP_SECRET_KEY or is
  generated once into DATA_DIR/secret.key.
* ``in_memory`` encrypts the signed-in users' passwords held in the session
  store. Its key is generated at process start and never written to disk, so a
  restart signs everyone out.
"""
import base64
import hashlib
import hmac
import os
import secrets

from cryptography.fernet import Fernet, InvalidToken

from . import config


def _load_at_rest_key() -> bytes:
    env = os.environ.get("APP_SECRET_KEY", "").strip()
    if env:
        return base64.urlsafe_b64encode(hashlib.sha256(env.encode()).digest())
    os.makedirs(config.DATA_DIR, exist_ok=True)
    path = os.path.join(config.DATA_DIR, "secret.key")
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


_at_rest = None
_in_memory = Fernet(Fernet.generate_key())


def _rest() -> Fernet:
    global _at_rest
    if _at_rest is None:
        _at_rest = Fernet(_load_at_rest_key())
    return _at_rest


def encrypt(value: str) -> str:
    if value is None or value == "":
        return ""
    return "enc:" + _rest().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value:
        return ""
    if not value.startswith("enc:"):
        return value
    try:
        return _rest().decrypt(value[4:].encode()).decode()
    except InvalidToken:
        return ""


def seal(value: str) -> bytes:
    return _in_memory.encrypt(value.encode())


def unseal(token: bytes) -> str:
    return _in_memory.decrypt(token).decode()


# ---- local (app) user password hashing: scrypt, no extra dependency ----

SCRYPT_LOG_N = 16  # 64 MiB per hash; older hashes ("scrypt$salt$key") used 2^14 and are upgraded at the next sign-in


def _scrypt(password: str, salt: bytes, log_n: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** log_n, r=8, p=1, dklen=32, maxmem=256 * 1024 * 1024)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = _scrypt(password, salt, SCRYPT_LOG_N)
    return f"scrypt${SCRYPT_LOG_N}$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def _parts(stored: str):
    parts = (stored or "").split("$")
    if len(parts) == 3:
        return 14, parts[1], parts[2]
    return int(parts[1]), parts[2], parts[3]


def verify_password(password: str, stored: str) -> bool:
    try:
        log_n, salt_b64, dk_b64 = _parts(stored)
        if not 10 <= log_n <= 20:
            return False
        dk = _scrypt(password, base64.b64decode(salt_b64), log_n)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except Exception:
        return False


def needs_rehash(stored: str) -> bool:
    try:
        return _parts(stored)[0] < SCRYPT_LOG_N
    except Exception:
        return True


_dummy = None


def burn_password_check(password: str):
    """Spend the same time as a real check, so a wrong user name answers no faster than a wrong password."""
    global _dummy
    if _dummy is None:
        _dummy = hash_password(secrets.token_urlsafe(16))
    verify_password(password, _dummy)


def generate_password(length: int = 16) -> str:
    """Random password satisfying AD complexity (upper, lower, digit, symbol)."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#$%^&*-_=+?"
    alphabet = upper + lower + digits + symbols
    while True:
        pw = [secrets.choice(upper), secrets.choice(lower), secrets.choice(digits), secrets.choice(symbols)]
        pw += [secrets.choice(alphabet) for _ in range(max(length, 8) - 4)]
        secrets.SystemRandom().shuffle(pw)
        return "".join(pw)
