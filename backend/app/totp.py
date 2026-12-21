"""Two-step sign-in with an authenticator app (TOTP, RFC 6238) for AD and local accounts.

Secrets are stored encrypted, recovery codes as hashes. Every code works once. If the last administrator loses
their phone, someone with access to the Docker host can help out:

    docker exec -it ad-admin-center python -m app.totp list
    docker exec -it ad-admin-center python -m app.totp reset NAME
    docker exec -it ad-admin-center python -m app.totp optional
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import urllib.parse

from . import crypto, db

STEP = 30
RECOVERY = 10
ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"   # no 0/o, 1/i/l


# ------------------------------------------------------------------ the algorithm
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, counter: int) -> str:
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    i = h[-1] & 15
    return f"{(struct.unpack('>I', h[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_counter(secret: str, code: str, now=None):
    """The time step this code belongs to (one step early or late is fine for clocks that are a bit off), or None."""
    cur = int((now or time.time()) // STEP)
    found = None
    for c in (cur, cur - 1, cur + 1):
        if hmac.compare_digest(code_at(secret, c), code):
            found = c
    return found


def uri(secret: str, account: str) -> str:
    label = urllib.parse.quote(f"Directory Admin Center:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=Directory%20Admin%20Center&algorithm=SHA1&digits=6&period={STEP}"


def qr(text: str) -> str:
    """The QR code as an image address the page can show."""
    import segno
    return segno.make(text, error="m").svg_data_uri(scale=5, border=3, dark="#000", light="#fff")


# ------------------------------------------------------------------ storage. key: "ad:<SID>" or "local:<user name>"
def get(key: str):
    rows = db.query("SELECT * FROM totp WHERE key=?", (key,)) if key else []
    return rows[0] if rows else None


def required() -> bool:
    return db.get_setting("totp_required", False) is True


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()   # 50 random bits: no slow hash needed


def _new_codes() -> tuple:
    codes = ["".join(secrets.choice(ALPHABET) for _ in range(5)) + "-" + "".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(RECOVERY)]
    return codes, json.dumps([_hash(c.replace("-", "")) for c in codes])


def enable(key: str, name: str, secret: str, counter: int) -> list:
    codes, hashed = _new_codes()
    db.execute("INSERT INTO totp(key, name, secret, last_counter, recovery, created, used) VALUES(?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
               "name=excluded.name, secret=excluded.secret, last_counter=excluded.last_counter, recovery=excluded.recovery, created=excluded.created, used=excluded.used",
               (key, name, crypto.encrypt(secret), counter, hashed, time.time(), time.time()))
    return codes


def new_recovery(key: str) -> list:
    codes, hashed = _new_codes()
    db.execute("UPDATE totp SET recovery=? WHERE key=?", (hashed, key))
    return codes


def disable(key: str):
    db.execute("DELETE FROM totp WHERE key=?", (key,))


def check(key: str, code: str) -> str:
    """'app', 'recovery' or '' (wrong). A code that worked can't be used again."""
    row = get(key)
    code = "".join(code.split()).replace("-", "").lower()
    if not row or not code:
        return ""
    if code.isdigit() and len(code) == 6:
        secret = crypto.decrypt(row["secret"])
        c = matching_counter(secret, code) if secret else None
        # the condition makes two simultaneous uses of one code impossible
        if c is not None and db.execute("UPDATE totp SET last_counter=?, used=? WHERE key=? AND last_counter<?", (c, time.time(), key, c)).rowcount:
            return "app"
        return ""
    left = json.loads(row["recovery"])
    h = _hash(code)
    if any(hmac.compare_digest(h, x) for x in left):
        rest = json.dumps([x for x in left if x != h])
        if db.execute("UPDATE totp SET recovery=?, used=? WHERE key=? AND recovery=?", (rest, time.time(), key, row["recovery"])).rowcount:
            return "recovery"
    return ""


def recovery_left(key: str) -> int:
    row = get(key)
    return len(json.loads(row["recovery"])) if row else 0


def listing() -> list:
    return [{"key": r["key"], "name": r["name"], "kind": r["key"].split(":")[0], "created": r["created"], "used": r["used"], "recovery_left": len(json.loads(r["recovery"]))}
            for r in db.query("SELECT * FROM totp ORDER BY name")]


# ------------------------------------------------------------------ rescue from the Docker host
def main(args) -> int:
    if hasattr(os, "geteuid") and os.geteuid() == 0:   # docker exec is root: don't leave files behind that the app can't write
        import pwd
        u = pwd.getpwnam("dac")
        os.setgid(u.pw_gid)
        os.setuid(u.pw_uid)
    if args[:1] == ["list"]:
        for r in listing():
            print(f"{r['name']}  ({'AD' if r['kind'] == 'ad' else 'local'} account)")
        print("Two-step sign-in is", "required for everyone" if required() else "optional")
    elif args[:1] == ["reset"] and len(args) == 2:
        rows = [r for r in listing() if args[1].lower() in (r["name"].lower(), r["name"].split("@")[0].lower())]
        if not rows:
            print(f"{args[1]} has no two-step sign-in. See: python -m app.totp list")
            return 1
        for r in rows:
            disable(r["key"])
            db.audit("system:docker", "system", "", "auth.totp_reset", r["name"], True)
            print(f"Two-step sign-in removed for {r['name']}")
    elif args == ["optional"]:
        db.set_setting("totp_required", False)
        db.audit("system:docker", "system", "", "settings.totp", "optional", True)
        print("Two-step sign-in is now optional")
    else:
        print("Usage: python -m app.totp list | reset NAME | optional")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
