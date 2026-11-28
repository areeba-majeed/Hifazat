"""Create demo accounts and documents for the presentation / security tests.

    python -m scripts.seed_demo

All passwords below are throwaway TEST values for a local demo - not real secrets.
"""
from __future__ import annotations

import uuid

from sqlalchemy import select

from app.crypto import hash_password
from app.documents import store_version
from app.factory import create_app
from app.models import Document, Permission, User

DEMO_USERS = [
    # username, password (test only), system role
    ("admin", "Copper-Tide-Demo-2026", "admin"),
    ("alice", "Orchid-Lamp-Demo-2026", "user"),
    ("bob",   "Granite-Kite-Demo-2026", "user"),
    ("carol", "Velvet-Moss-Demo-2026", "user"),
    ("mallory", "Silent-Fox-Demo-2026", "user"),
]

DEMO_DOCS = [
    # owner, title, filename, content, [(grantee, role)]
    ("alice", "Q4 Budget (confidential)", "q4-budget.txt",
     b"CONFIDENTIAL - Q4 budget\nMarketing: 1,200,000 PKR\nR&D: 3,450,000 PKR\n", [("bob", "viewer"), ("carol", "editor")]),
    ("alice", "Salary review notes", "salary-review.txt",
     b"CONFIDENTIAL - salary review notes. Do not distribute.\n", []),
    ("bob", "Project plan", "project-plan.md",
     b"# Project plan\n1. Design\n2. Build\n3. Test\n", [("alice", "viewer")]),
]


def main() -> None:
    app = create_app()
    state = app.state
    with state.SessionLocal() as db:
        users = {}
        for name, pw, role in DEMO_USERS:
            u = db.scalar(select(User).where(User.username == name))
            if u is None:
                u = User(username=name, password_hash=hash_password(pw), role=role)
                db.add(u)
                db.commit()
                state.audit.record("USER_SEEDED", actor_name="seed-script", target=f"user:{u.id}",
                                   details={"username": name, "role": role})
                print(f"created user {name:8s} role={role:5s} password={pw}")
            else:
                print(f"user {name} already exists - skipped")
            users[name] = u

        for owner, title, filename, content, grants in DEMO_DOCS:
            o = users[owner]
            if db.scalar(select(Document).where(Document.owner_id == o.id, Document.title == title)):
                continue
            doc = Document(id=str(uuid.uuid4()), owner_id=o.id, title=title,
                           original_filename=filename, current_version=1)
            db.add(doc)
            db.flush()
            store_version(state, db, doc, 1, content, o)
            for grantee, role in grants:
                db.add(Permission(document_id=doc.id, user_id=users[grantee].id,
                                  role=role, granted_by=o.id))
            db.commit()
            state.audit.record("DOC_UPLOAD", actor=o, target=doc.id, details={"seeded": True})
            for grantee, role in grants:
                state.audit.record("PERMISSION_GRANT", actor=o, target=doc.id,
                                   details={"grantee": f"user:{users[grantee].id}", "role": role})
            print(f"created document '{title}' owned by {owner}: {doc.id}")


if __name__ == "__main__":
    main()
