"""Administrator functions: user management, audit investigation.

Least privilege: admins see WHO did WHAT to WHICH document id and WHEN, but
they get no route that returns document contents or titles of other users.
"""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select

from .factory import render
from .models import AuditLog, Document, User, utcnow
from .security import Ctx, csrf_ctx, require_admin, revoke_user_sessions

router = APIRouter(prefix="/admin")


def _admin_post(ctx: Ctx = Depends(csrf_ctx)) -> Ctx:
    return require_admin(ctx)


def _alerts(ctx: Ctx) -> list[dict]:
    """Simple heuristics an investigator can use to spot suspicious activity."""
    since = (utcnow() - timedelta(hours=24)).isoformat()
    rows = ctx.db.execute(
        select(AuditLog.actor_name, AuditLog.outcome, func.count())
        .where(AuditLog.ts >= since, AuditLog.outcome.in_(["DENIED", "FAILURE", "ALERT"]))
        .group_by(AuditLog.actor_name, AuditLog.outcome)).all()
    by_actor: dict[str, dict] = {}
    for actor, outcome, n in rows:
        by_actor.setdefault(actor, {"actor": actor, "DENIED": 0, "FAILURE": 0, "ALERT": 0})[outcome] = n
    flagged = [a for a in by_actor.values() if a["DENIED"] >= 3 or a["FAILURE"] >= 3 or a["ALERT"]]
    return sorted(flagged, key=lambda a: -(a["DENIED"] + a["FAILURE"] + 10 * a["ALERT"]))


@router.get("")
def admin_home(ctx: Ctx = Depends(require_admin), msg: str = ""):
    users = ctx.db.scalars(select(User).order_by(User.id)).all()
    doc_counts = dict(ctx.db.execute(
        select(Document.owner_id, func.count()).group_by(Document.owner_id)).all())
    notices = {"disabled": "User disabled and signed out.", "enabled": "User enabled.",
               "unlocked": "User unlocked.", "sessions": "All sessions for that user were revoked."}
    return render(ctx.request, "admin.html", ctx, users=users, doc_counts=doc_counts,
                  alerts=_alerts(ctx), now=utcnow(), notice=notices.get(msg))


@router.post("/users/{user_id}/{op}")
def user_action(user_id: int, op: str, ctx: Ctx = Depends(_admin_post)):
    target = ctx.db.get(User, user_id)
    if target is None or op not in ("disable", "enable", "unlock", "sessions"):
        raise HTTPException(404, "Not found.")
    if target.id == ctx.user.id and op == "disable":
        raise HTTPException(400, "You cannot disable your own account.")
    if op == "disable":
        target.is_active = False
        revoke_user_sessions(ctx.db, target.id)
    elif op == "enable":
        target.is_active = True
    elif op == "unlock":
        target.locked_until, target.failed_logins = None, 0
    elif op == "sessions":
        revoke_user_sessions(ctx.db, target.id)
    ctx.db.commit()
    ctx.audit(f"ADMIN_USER_{op.upper()}", target=f"user:{target.id}")
    msg = {"disable": "disabled", "enable": "enabled", "unlock": "unlocked", "sessions": "sessions"}[op]
    return RedirectResponse(f"/admin?msg={msg}", 303)


@router.get("/audit")
def audit_view(ctx: Ctx = Depends(require_admin), actor: str = "", action: str = "",
               outcome: str = "", target: str = "", verify: int = 0):
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(300)
    if actor:
        q = q.where(AuditLog.actor_name == actor)
    if action:
        q = q.where(AuditLog.action == action)
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    if target:
        q = q.where(AuditLog.target == target)
    rows = ctx.db.scalars(q).all()
    for r in rows:
        try:
            r.details_obj = json.loads(r.details)
        except ValueError:
            r.details_obj = {"_raw": r.details}
    result = None
    if verify:
        result = ctx.state.audit.verify()
        ctx.audit("AUDIT_VERIFY", "SUCCESS" if result["ok"] else "ALERT",
                  checked=result["checked"], problems=len(result["problems"]))
    actions = ctx.db.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    return render(ctx.request, "audit.html", ctx, rows=rows, result=result, actions=actions,
                  f={"actor": actor, "action": action, "outcome": outcome, "target": target})
