"""Registration, login/logout, account (password change, active sessions)."""
from __future__ import annotations

import re
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .crypto import hash_password, new_token, password_needs_rehash, verify_password
from .factory import render
from .models import User, UserSession, utcnow
from .security import (PRE_CSRF_COOKIE, SESSION_COOKIE, Ctx, check_pre_session_csrf, client_ip,
                       create_session, csrf_ctx, current_ctx, get_db, revoke_user_sessions)

router = APIRouter()

USERNAME_RE = re.compile(r"[A-Za-z0-9_.\-]{3,32}")
BAD_LOGIN = "Invalid username or password."  # same text for every failure: no user enumeration


def _auth_page(request: Request, name: str, status_code: int = 200, **context):
    """Render login/register with a double-submit CSRF token (no session exists yet)."""
    token = request.cookies.get(PRE_CSRF_COOKIE) or new_token()
    resp = render(request, name, status_code=status_code, csrf=token, **context)
    resp.set_cookie(PRE_CSRF_COOKIE, token, httponly=True, samesite="strict",
                    secure=request.app.state.settings.secure_cookies)
    return resp


def _password_problem(request: Request, password: str, confirm: str) -> str | None:
    n = request.app.state.settings.min_password_length
    if len(password) < n:
        return f"Password must be at least {n} characters."
    if password != confirm:
        return "Passwords do not match."
    return None


@router.get("/")
def home():
    return RedirectResponse("/dashboard", 303)


@router.get("/login")
def login_page(request: Request):
    return _auth_page(request, "login.html")


@router.post("/login", dependencies=[Depends(check_pre_session_csrf)])
def login(request: Request, username: str = Form(...), password: str = Form(...),
          db: Session = Depends(get_db)):
    settings, audit, ip = request.app.state.settings, request.app.state.audit, client_ip(request)
    user = db.scalar(select(User).where(User.username == username[:64]))
    now = utcnow()

    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(None, password)  # keep timing the same as a normal failure
        audit.record("LOGIN", "DENIED", actor=user, ip=ip, details={"reason": "account locked"})
        return _auth_page(request, "login.html", 401, error=BAD_LOGIN, username=username)

    ok = verify_password(user.password_hash if user else None, password)
    if not ok or not user.is_active:
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
                audit.record("ACCOUNT_LOCKED", "ALERT", actor=user, ip=ip,
                             details={"minutes": settings.lockout_minutes})
            db.commit()
        audit.record("LOGIN", "FAILURE", actor=user, actor_name=None if user else "anonymous",
                     ip=ip, details={"username": username[:64]})
        return _auth_page(request, "login.html", 401, error=BAD_LOGIN, username=username)

    user.failed_logins, user.locked_until = 0, None
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    db.commit()
    token = create_session(request, db, user)
    audit.record("LOGIN", actor=user, ip=ip)

    resp = RedirectResponse("/dashboard", 303)
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict",
                    secure=settings.secure_cookies,
                    max_age=settings.session_absolute_hours * 3600)
    resp.delete_cookie(PRE_CSRF_COOKIE)
    return resp


@router.get("/register")
def register_page(request: Request):
    return _auth_page(request, "register.html")


@router.post("/register", dependencies=[Depends(check_pre_session_csrf)])
def register(request: Request, username: str = Form(...), password: str = Form(...),
             confirm: str = Form(...), db: Session = Depends(get_db)):
    error = (None if USERNAME_RE.fullmatch(username)
             else "Username must be 3-32 letters, digits, _ . or -.")
    error = error or _password_problem(request, password, confirm)
    if error is None and db.scalar(select(User).where(User.username == username)):
        error = "That username is not available."
    if error:
        return _auth_page(request, "register.html", 400, error=error, username=username)

    user = User(username=username, password_hash=hash_password(password), role="user")
    db.add(user)
    db.commit()
    request.app.state.audit.record("REGISTER", actor=user, ip=client_ip(request))
    return _auth_page(request, "login.html", notice="Account created. Please sign in.",
                      username=username)


@router.post("/logout")
def logout(ctx: Ctx = Depends(csrf_ctx)):
    ctx.session.revoked = True  # server-side: a stolen cookie stops working too
    ctx.db.commit()
    ctx.audit("LOGOUT")
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


def _account_page(ctx: Ctx, status_code: int = 200, **extra):
    sessions = ctx.db.scalars(
        select(UserSession).where(UserSession.user_id == ctx.user.id,
                                  UserSession.revoked.is_(False),
                                  UserSession.expires_at > utcnow())
        .order_by(UserSession.last_seen.desc())).all()
    return render(ctx.request, "account.html", ctx, status_code=status_code,
                  sessions=sessions, **extra)


@router.get("/account")
def account(ctx: Ctx = Depends(current_ctx)):
    return _account_page(ctx)


@router.post("/account/password")
def change_password(current: str = Form(...), password: str = Form(...),
                    confirm: str = Form(...), ctx: Ctx = Depends(csrf_ctx)):
    if not verify_password(ctx.user.password_hash, current):
        ctx.audit("PASSWORD_CHANGE", "FAILURE", reason="wrong current password")
        return _account_page(ctx, 400, error="Current password is incorrect.")
    error = _password_problem(ctx.request, password, confirm)
    if error:
        return _account_page(ctx, 400, error=error)

    ctx.user.password_hash = hash_password(password)
    ctx.db.commit()
    revoke_user_sessions(ctx.db, ctx.user.id, except_id=ctx.session.id)
    ctx.audit("PASSWORD_CHANGE")
    return _account_page(ctx, notice="Password changed. Your other sessions were signed out.")
