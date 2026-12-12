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

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, dk_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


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
