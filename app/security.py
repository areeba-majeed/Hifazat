"""Authentication (sessions, CSRF) and authorization (RBAC + per-document DAC).

Authorization rule: EVERY document route calls `authorize()` on the server.
The UI hides buttons for convenience only - it is never the control.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .crypto import constant_eq, new_token, token_hash
from .models import AuditLog, Document, Permission, User, UserSession, utcnow

SESSION_COOKIE = "sdms_session"
PRE_CSRF_COOKIE = "sdms_pre_csrf"

# Which per-document roles may perform which action (least privilege).
DOC_PERMISSIONS: dict[str, set[str]] = {
    "view":     {"owner", "editor", "viewer"},
    "download": {"owner", "editor", "viewer"},
    "verify":   {"owner", "editor", "viewer"},
    "update":   {"owner", "editor"},
    "share":    {"owner"},
    "delete":   {"owner"},
}
# Note: the system role "admin" is intentionally absent - administrators manage
# users and audit logs but get NO implicit access to document contents.

DENIAL_ALERT_THRESHOLD = 5     # denials ...
DENIAL_ALERT_WINDOW_MIN = 10   # ... within this many minutes => ALERT record


class LoginRequired(Exception):
    pass


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


def get_db(request: Request) -> Iterator[Session]:
    db = request.app.state.SessionLocal()
    try:
        yield db
    finally:
        db.close()


@dataclass
class Ctx:
    request: Request
    db: Session
    user: User
    session: UserSession

    @property
    def state(self):
        return self.request.app.state

    @property
    def ip(self) -> str:
        return client_ip(self.request)

    def audit(self, event: str, outcome: str = "SUCCESS", target: str = "-", **details):
        self.state.audit.record(event, outcome, actor=self.user, target=target,
                                ip=self.ip, details=details or None)


# ------------------------------------------------------------------ sessions

def create_session(request: Request, db: Session, user: User) -> str:
    """New random token on every login (prevents session fixation).
    Only the SHA-256 of the token is stored server-side."""
    settings = request.app.state.settings
    token = new_token()
    now = utcnow()
    db.add(UserSession(
        token_hash=token_hash(token), user_id=user.id, csrf_token=new_token(),
        created_at=now, last_seen=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=client_ip(request),
    ))
    db.commit()
    return token


def revoke_user_sessions(db: Session, user_id: int, except_id: int | None = None) -> None:
    for s in db.scalars(select(UserSession).where(UserSession.user_id == user_id,
                                                  UserSession.revoked.is_(False))):
        if s.id != except_id:
            s.revoked = True
    db.commit()


def current_ctx(request: Request, db: Session = Depends(get_db)) -> Ctx:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise LoginRequired()
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token)))
    now = utcnow()
    idle = timedelta(minutes=request.app.state.settings.session_idle_minutes)
    if (sess is None or sess.revoked or sess.expires_at <= now
            or now - sess.last_seen > idle or not sess.user.is_active):
        raise LoginRequired()
    sess.last_seen = now
    db.commit()
    return Ctx(request=request, db=db, user=sess.user, session=sess)


async def csrf_ctx(request: Request, ctx: Ctx = Depends(current_ctx)) -> Ctx:
    """Use on every state-changing (POST) route: synchroniser-token CSRF check."""
    form = await request.form()
    sent = form.get("csrf_token")
    if not isinstance(sent, str) or not constant_eq(sent, ctx.session.csrf_token):
        ctx.audit("CSRF_REJECTED", "DENIED", target=request.url.path)
        raise HTTPException(403, "Request rejected: invalid or missing CSRF token.")
    return ctx


async def check_pre_session_csrf(request: Request) -> None:
    """Double-submit cookie check for login/register (no session exists yet)."""
    form = await request.form()
    sent, cookie = form.get("csrf_token"), request.cookies.get(PRE_CSRF_COOKIE)
    if not isinstance(sent, str) or not cookie or not constant_eq(sent, cookie):
        raise HTTPException(403, "Request rejected: invalid or missing CSRF token. Reload the page.")


def require_admin(ctx: Ctx = Depends(current_ctx)) -> Ctx:
    if ctx.user.role != "admin":
        ctx.audit("ADMIN_ACCESS", "DENIED", target=ctx.request.url.path)
        _maybe_alert(ctx)
        raise HTTPException(403, "Administrator role required.")
    return ctx


# ------------------------------------------------------------- authorization

def effective_role(db: Session, user: User, doc: Document) -> str | None:
    if doc.owner_id == user.id:
        return "owner"
    perm = db.scalar(select(Permission).where(Permission.document_id == doc.id,
                                              Permission.user_id == user.id))
    if perm is None:
        return None
    if perm.expires_at is not None and perm.expires_at <= utcnow():
        return None  # expired grants are treated exactly like no grant
    return perm.role


def authorize(ctx: Ctx, doc_id: str, action: str) -> tuple[Document, str]:
    """Default-deny check run on every document operation.

    Non-existent and forbidden documents return the SAME 404 response so an
    attacker cannot use the error to discover which document ids exist."""
    doc = ctx.db.get(Document, doc_id) if len(doc_id) <= 36 else None
    role = effective_role(ctx.db, ctx.user, doc) if doc else None
    if role is None or role not in DOC_PERMISSIONS[action]:
        ctx.audit("DOC_ACCESS", "DENIED", target=doc_id[:64], action=action,
                  role=role or "none",
                  reason="no such document" if doc is None else "insufficient permission")
        _maybe_alert(ctx)
        raise HTTPException(404, "Document not found or access denied.")
    return doc, role


def _maybe_alert(ctx: Ctx) -> None:
    """Raise a security ALERT record when a user racks up many denials."""
    since = (utcnow() - timedelta(minutes=DENIAL_ALERT_WINDOW_MIN)).isoformat()
    n = ctx.db.scalar(select(func.count()).select_from(AuditLog).where(
        AuditLog.actor_id == ctx.user.id, AuditLog.outcome == "DENIED", AuditLog.ts >= since))
    if n == DENIAL_ALERT_THRESHOLD:
        ctx.audit("SUSPICIOUS_ACTIVITY", "ALERT", target=f"user:{ctx.user.id}",
                  denials=n, window_minutes=DENIAL_ALERT_WINDOW_MIN)
