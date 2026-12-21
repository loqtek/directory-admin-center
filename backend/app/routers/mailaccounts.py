"""The routes Google and the mail server have in common, and the ones that cut across every kind of linked account."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, crypto, linked, permissions
from ..ldapconn import AD, LdapError
from ..linked import MailAccount
from ..msgraph import GraphError
from ..sessions import ad_dep, audit, get as get_session

router = APIRouter(prefix="/api/linked", tags=["linked accounts"])


@router.get("/accounts")
def accounts(dn: str, ad: AD = Depends(ad_dep)):
    """The Google, Microsoft 365 and mail server accounts of one AD user."""
    return {"accounts": linked.of_user(ad, dn)}


class CreateIn(MailAccount):
    dn: str = ""     # an AD user this account belongs to: their email attribute is filled in if it's empty


class EditIn(BaseModel):
    displayName: str | None = None
    givenName: str | None = None
    surname: str | None = None
    jobTitle: str | None = None
    department: str | None = None
    org_unit: str | None = None


class BlockIn(BaseModel):
    blocked: bool


class PasswordIn(BaseModel):
    password: str = ""
    must_change: bool = True


def account_routes(key: str, p) -> APIRouter:
    """/api/<key>/...: p is the provider module (see linked.py)."""
    r = APIRouter(prefix=f"/api/{key}", tags=[p.LABEL])

    def need(request: Request):
        s = get_session(request)
        permissions.require(s, p.PERM)
        if not p.enabled():
            raise GraphError(f"{p.LABEL} isn't connected. Set it up in Settings.", 409)
        return s

    def change(request: Request, uid: str, action: str, fn, details=None):
        s = need(request)
        u = p.get(uid)
        try:
            fn(u)
        except GraphError as e:
            audit(s, f"{key}.{action}", u["address"], False, {**(details or {}), "error": e.message})
            raise
        audit(s, f"{key}.{action}", u["address"], True, details)

    @r.get("/options")
    def options(request: Request):
        need(request)
        return p.options()

    @r.get("/users")
    def users(request: Request, q: str = ""):
        need(request)
        rows, more = p.search(q.strip()[:100])
        return {"users": rows, "more": more}

    @r.get("/users/{uid}")
    def user(uid: str, request: Request):
        need(request)
        return p.get(uid)

    @r.post("/users")
    def create(b: CreateIn, request: Request):
        s = need(request)
        try:
            warnings = p.preflight(b, with_ad=bool(b.dn))
            out = p.create_account(b)
        except GraphError as e:
            audit(s, f"{key}.user_create", b.address, False, {"error": e.message})
            raise
        out["warnings"] = warnings + out["warnings"]
        if b.dn and permissions.has(s, "users.manage"):
            gen = ad_dep(request)
            try:
                ad = next(gen)
                if hasattr(p, "in_use"):
                    p.in_use(ad, b.address)
                e = ad.get(b.dn, ["mail"])
                if e and not adutil.first(e, "mail"):
                    ad.modify(b.dn, {"mail": ("replace", [b.address])})
            except LdapError as e:
                out["warnings"].append(f"The email address wasn't added to the AD user: {e.message}")
            finally:
                gen.close()
        audit(s, f"{key}.user_create", b.address, True, {"ad_user": b.dn, "id": out["id"], "warnings": out["warnings"]})
        return out

    @r.patch("/users/{uid}")
    def edit(uid: str, b: EditIn, request: Request):
        changes = {k: v.strip() for k, v in b.dict(exclude_none=True).items()}
        if changes:
            change(request, uid, "user_edit", lambda u: p.edit(u, changes), {"changes": changes})
        return {"ok": True}

    @r.post("/users/{uid}/block")
    def block(uid: str, b: BlockIn, request: Request):
        change(request, uid, "block" if b.blocked else "unblock", lambda u: p.set_blocked(u["id"], b.blocked))
        return {"ok": True}

    @r.post("/users/{uid}/password")
    def password(uid: str, b: PasswordIn, request: Request):
        pw = b.password or crypto.generate_password()

        def go(u):
            if u["password"] is not True:
                raise GraphError(u["password"], 409)
            p.set_password(u["id"], pw, b.must_change)
        change(request, uid, "password", go, {"must_change": b.must_change})
        return {"ok": True, "password": None if b.password else pw}
    return r


def check_address(address: str, domains: list, what: str) -> str:
    """The address, tidied up; raises when it can't be used with one of these domains."""
    from .m365 import ADDRESS
    address = address.strip().lower()
    local, _, domain = address.partition("@")
    if not ADDRESS.match(local) or local.endswith(".") or ".." in local:
        raise GraphError(f"“{address}” isn't a usable email address (letters, digits and . _ - before the @)", 400)
    if domain not in domains:
        raise GraphError(f"“{domain}” isn't {what}", 400)
    return address


def admin(request: Request):
    s = get_session(request)
    permissions.require(s, "settings.manage")
    return s


__all__ = ["router", "account_routes", "check_address", "admin", "MailAccount", "GraphError", "HTTPException"]
