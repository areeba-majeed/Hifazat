"""Document upload / download / versions / verify / delete / sharing."""
from __future__ import annotations

import re
import uuid
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import crypto
from .crypto import IntegrityError
from .documents import delete_document, read_version, store_version, verify_version
from .factory import render
from .models import Document, Permission, ShareLink, User, utcnow
from .security import Ctx, authorize, client_ip, csrf_ctx, current_ctx, get_db

router = APIRouter()

MESSAGES = {
    "uploaded": "Document encrypted and stored.",
    "updated": "New version encrypted and stored.",
    "shared": "Access granted.",
    "revoked": "Access revoked. It takes effect on the user's next request.",
    "link_revoked": "Share link revoked.",
    "deleted": "Document and all its versions were deleted.",
}


def _clean_filename(name: str | None) -> str:
    name = (name or "file").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f\"]", "", name).strip() or "file"
    return name[:255]


async def _read_upload(ctx: Ctx, file: UploadFile) -> bytes:
    limit = ctx.state.settings.max_upload_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File too large (limit {limit // (1024 * 1024)} MB).")
    if not data:
        raise HTTPException(400, "Empty file.")
    return data


def _attachment(data: bytes, filename: str) -> Response:
    # Always octet-stream + attachment: the browser never renders user content
    # inline (prevents stored XSS through uploaded HTML/SVG).
    return Response(data, media_type="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
        "Cache-Control": "no-store",
    })


def _integrity_failure():
    raise HTTPException(409, "Integrity check failed: this document has been modified outside "
                             "the application and will not be served. The event was logged.")


# ------------------------------------------------------------------ listing

@router.get("/dashboard")
def dashboard(ctx: Ctx = Depends(current_ctx), msg: str = ""):
    owned = ctx.db.scalars(select(Document).where(Document.owner_id == ctx.user.id)
                           .order_by(Document.updated_at.desc())).all()
    now = utcnow()
    shared = [
        (p, ctx.db.get(Document, p.document_id))
        for p in ctx.db.scalars(select(Permission).where(Permission.user_id == ctx.user.id))
        if p.expires_at is None or p.expires_at > now
    ]
    return render(ctx.request, "dashboard.html", ctx, owned=owned, shared=shared,
                  notice=MESSAGES.get(msg))


@router.post("/documents")
async def upload(title: str = Form(""), file: UploadFile = File(...),
                 ctx: Ctx = Depends(csrf_ctx)):
    data = await _read_upload(ctx, file)
    title = title.strip()[:200] or _clean_filename(file.filename)
    doc = Document(id=str(uuid.uuid4()), owner_id=ctx.user.id, title=title,
                   original_filename=_clean_filename(file.filename), current_version=1)
    ctx.db.add(doc)
    ctx.db.flush()
    v = store_version(ctx.state, ctx.db, doc, 1, data, ctx.user)
    ctx.db.commit()
    ctx.audit("DOC_UPLOAD", target=doc.id, version=1, size=v.size, sha256=v.sha256)
    return RedirectResponse(f"/documents/{doc.id}?msg=uploaded", 303)


# ------------------------------------------------------------------ one doc

def _doc_page(ctx: Ctx, doc: Document, role: str, status_code: int = 200, **extra):
    perms = links = []
    if role == "owner":
        perms = doc.permissions
        links = sorted(doc.share_links, key=lambda l: l.created_at, reverse=True)
    return render(ctx.request, "document.html", ctx, status_code, doc=doc, role=role,
                  perms=perms, links=links, now=utcnow(), **extra)


@router.get("/documents/{doc_id}")
def view_document(doc_id: str, ctx: Ctx = Depends(current_ctx), msg: str = ""):
    doc, role = authorize(ctx, doc_id, "view")
    return _doc_page(ctx, doc, role, notice=MESSAGES.get(msg))


@router.get("/documents/{doc_id}/download")
def download(doc_id: str, ctx: Ctx = Depends(current_ctx)):
    doc, role = authorize(ctx, doc_id, "download")
    v = doc.versions[-1]
    try:
        data = read_version(ctx.state, v)
    except IntegrityError as exc:
        ctx.audit("INTEGRITY_FAILURE", "ALERT", target=doc.id, version=v.version, check=str(exc))
        _integrity_failure()
    ctx.audit("DOC_DOWNLOAD", target=doc.id, version=v.version, role=role)
    return _attachment(data, doc.original_filename)


@router.get("/documents/{doc_id}/verify")
def verify(doc_id: str, ctx: Ctx = Depends(current_ctx)):
    doc, role = authorize(ctx, doc_id, "verify")
    reports = [verify_version(ctx.state, v) for v in doc.versions]
    intact = all(r["ok"] for r in reports)
    ctx.audit("DOC_VERIFY", "SUCCESS" if intact else "ALERT", target=doc.id,
              result="intact" if intact else "TAMPERED",
              failed_versions=[r["version"] for r in reports if not r["ok"]])
    return _doc_page(ctx, doc, role, reports=reports, intact=intact)


@router.post("/documents/{doc_id}/versions")
async def new_version(doc_id: str, file: UploadFile = File(...), ctx: Ctx = Depends(csrf_ctx)):
    doc, role = authorize(ctx, doc_id, "update")
    data = await _read_upload(ctx, file)
    version = doc.current_version + 1
    v = store_version(ctx.state, ctx.db, doc, version, data, ctx.user)
    doc.current_version = version
    doc.updated_at = utcnow()
    ctx.db.commit()
    ctx.audit("DOC_NEW_VERSION", target=doc.id, version=version, role=role, sha256=v.sha256)
    return RedirectResponse(f"/documents/{doc.id}?msg=updated", 303)


@router.post("/documents/{doc_id}/delete")
def delete(doc_id: str, ctx: Ctx = Depends(csrf_ctx)):
    doc, _ = authorize(ctx, doc_id, "delete")
    n = delete_document(ctx.state, ctx.db, doc)
    ctx.audit("DOC_DELETE", target=doc_id, versions_destroyed=n)
    return RedirectResponse("/dashboard?msg=deleted", 303)


# ------------------------------------------------------------------ sharing

@router.post("/documents/{doc_id}/share")
def share(doc_id: str, username: str = Form(...), role: str = Form(...),
          expires_days: int = Form(0), ctx: Ctx = Depends(csrf_ctx)):
    doc, my_role = authorize(ctx, doc_id, "share")
    error = None
    target = ctx.db.scalar(select(User).where(User.username == username.strip()))
    if role not in ("viewer", "editor"):
        error = "Role must be viewer or editor."
    elif not 0 <= expires_days <= 365:
        error = "Expiry must be between 0 (never) and 365 days."
    elif target is None or not target.is_active:
        error = "No active user with that username."
    elif target.id == ctx.user.id:
        error = "You already own this document."
    if error:
        ctx.audit("PERMISSION_GRANT", "FAILURE", target=doc.id, reason=error)
        return _doc_page(ctx, doc, my_role, 400, error=error)

    expires = utcnow() + timedelta(days=expires_days) if expires_days else None
    perm = ctx.db.scalar(select(Permission).where(Permission.document_id == doc.id,
                                                  Permission.user_id == target.id))
    if perm is None:
        perm = Permission(document_id=doc.id, user_id=target.id, granted_by=ctx.user.id, role=role)
        ctx.db.add(perm)
    perm.role, perm.expires_at, perm.granted_at = role, expires, utcnow()
    ctx.db.commit()
    ctx.audit("PERMISSION_GRANT", target=doc.id, grantee=f"user:{target.id}", role=role,
              expires=expires.isoformat() if expires else "never")
    return RedirectResponse(f"/documents/{doc.id}?msg=shared", 303)


@router.post("/documents/{doc_id}/permissions/{perm_id}/revoke")
def revoke(doc_id: str, perm_id: int, ctx: Ctx = Depends(csrf_ctx)):
    doc, _ = authorize(ctx, doc_id, "share")
    perm = ctx.db.get(Permission, perm_id)
    if perm is None or perm.document_id != doc.id:   # no cross-document IDOR on perm ids
        ctx.audit("PERMISSION_REVOKE", "DENIED", target=doc.id, permission_id=perm_id)
        raise HTTPException(404, "Permission not found.")
    grantee = perm.user_id
    ctx.db.delete(perm)
    ctx.db.commit()
    ctx.audit("PERMISSION_REVOKE", target=doc.id, grantee=f"user:{grantee}")
    return RedirectResponse(f"/documents/{doc.id}?msg=revoked", 303)


@router.post("/documents/{doc_id}/links")
def create_link(doc_id: str, hours: int = Form(24), max_uses: int = Form(3),
                ctx: Ctx = Depends(csrf_ctx)):
    doc, role = authorize(ctx, doc_id, "share")
    max_hours = ctx.state.settings.share_link_max_hours
    if not (1 <= hours <= max_hours and 1 <= max_uses <= 20):
        return _doc_page(ctx, doc, role, 400,
                         error=f"Links must expire within 1-{max_hours} hours and allow 1-20 downloads.")
    token = crypto.new_token()
    link = ShareLink(document_id=doc.id, token_hash=crypto.token_hash(token),
                     created_by=ctx.user.id, expires_at=utcnow() + timedelta(hours=hours),
                     max_uses=max_uses)
    ctx.db.add(link)
    ctx.db.commit()
    ctx.audit("SHARE_LINK_CREATE", target=doc.id, link_id=link.id, hours=hours, max_uses=max_uses)
    # The raw token is shown exactly once and never stored.
    url = str(ctx.request.base_url) + f"s/{token}"
    return _doc_page(ctx, doc, role, new_link=url)


@router.post("/documents/{doc_id}/links/{link_id}/revoke")
def revoke_link(doc_id: str, link_id: int, ctx: Ctx = Depends(csrf_ctx)):
    doc, _ = authorize(ctx, doc_id, "share")
    link = ctx.db.get(ShareLink, link_id)
    if link is None or link.document_id != doc.id:
        raise HTTPException(404, "Link not found.")
    link.revoked_at = utcnow()
    ctx.db.commit()
    ctx.audit("SHARE_LINK_REVOKE", target=doc.id, link_id=link.id)
    return RedirectResponse(f"/documents/{doc.id}?msg=link_revoked#links", 303)


@router.get("/s/{token}")
def use_link(token: str, request: Request, db: Session = Depends(get_db)):
    """Bearer link: anyone holding it can download until it expires, runs out
    of uses or is revoked. Same generic error for every failure reason."""
    audit, ip = request.app.state.audit, client_ip(request)
    link = db.scalar(select(ShareLink).where(ShareLink.token_hash == crypto.token_hash(token)))
    now = utcnow()
    reason = None
    if link is None:
        reason = "unknown token"
    elif link.revoked_at:
        reason = "revoked"
    elif link.expires_at <= now:
        reason = "expired"
    elif link.use_count >= link.max_uses:
        reason = "use limit reached"
    else:
        doc = db.get(Document, link.document_id)
        if doc is None or not doc.owner.is_active:
            reason = "document unavailable"
    if reason:
        audit.record("SHARE_LINK_USE", "DENIED", ip=ip,
                     target=link.document_id if link else "-",
                     details={"reason": reason, "link_id": link.id if link else None})
        raise HTTPException(404, "This link is invalid, expired or has been revoked.")

    v = doc.versions[-1]
    try:
        data = read_version(request.app.state, v)
    except IntegrityError as exc:
        audit.record("INTEGRITY_FAILURE", "ALERT", ip=ip, target=doc.id,
                     details={"version": v.version, "check": str(exc), "via": "share link"})
        _integrity_failure()
    link.use_count += 1
    db.commit()
    audit.record("SHARE_LINK_USE", ip=ip, target=doc.id,
                 details={"link_id": link.id, "use": link.use_count, "max": link.max_uses})
    return _attachment(data, doc.original_filename)
