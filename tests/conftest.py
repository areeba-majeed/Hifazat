"""Test fixtures: every test gets a brand-new app with its own temp data and
keys directories, so tests never touch real data."""
from __future__ import annotations

import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto import hash_password
from app.factory import create_app
from app.models import User

CSRF_RE = re.compile(r'name="csrf-token" content="([^"]*)"')
PASSWORDS = {
    "alice": "Orchid-Lamp-Test-0001",
    "bob": "Granite-Kite-Test-0002",
    "carol": "Velvet-Moss-Test-0003",
    "admin": "Copper-Tide-Test-0004",
}


@pytest.fixture
def app(tmp_path):
    settings = Settings(data_dir=tmp_path / "data", key_dir=tmp_path / "keys")
    application = create_app(settings)
    yield application
    application.state.engine.dispose()


@pytest.fixture
def db_path(app):
    return app.state.settings.db_path


def raw_db(app) -> sqlite3.Connection:
    return sqlite3.connect(app.state.settings.db_path)


def csrf(client: TestClient, path: str = "/dashboard") -> str:
    return CSRF_RE.search(client.get(path).text).group(1)


def login(app, username: str, password: str | None = None) -> TestClient:
    c = TestClient(app)
    r = c.post("/login", data={"username": username, "password": password or PASSWORDS[username],
                               "csrf_token": csrf(c, "/login")})
    assert r.url.path == "/dashboard", f"login failed for {username}"
    return c


def register(app, username: str) -> TestClient:
    c = TestClient(app)
    pw = PASSWORDS[username]
    r = c.post("/register", data={"username": username, "password": pw, "confirm": pw,
                                  "csrf_token": csrf(c, "/register")})
    assert r.status_code == 200 and "Account created" in r.text
    return login(app, username)


def make_admin(app) -> TestClient:
    with app.state.SessionLocal() as db:
        db.add(User(username="admin", password_hash=hash_password(PASSWORDS["admin"]), role="admin"))
        db.commit()
    return login(app, "admin")


def upload(client: TestClient, content: bytes = b"TOP SECRET: launch codes 1234",
           title: str = "Secret plan", filename: str = "plan.txt") -> str:
    r = client.post("/documents", data={"title": title, "csrf_token": csrf(client)},
                    files={"file": (filename, content, "text/plain")})
    assert r.status_code == 200, r.text
    return r.url.path.rsplit("/", 1)[-1]


def share(owner: TestClient, doc_id: str, username: str, role: str = "viewer", days: int = 0):
    return owner.post(f"/documents/{doc_id}/share",
                      data={"username": username, "role": role, "expires_days": days,
                            "csrf_token": csrf(owner)})


def audit_rows(app, **where):
    con = raw_db(app)
    q = "SELECT id, actor_name, action, outcome, target, details FROM audit_log"
    if where:
        q += " WHERE " + " AND ".join(f"{k}=?" for k in where)
    rows = con.execute(q, tuple(where.values())).fetchall()
    con.close()
    return rows


@pytest.fixture
def users(app):
    """alice and bob and carol registered and logged in."""
    return {name: register(app, name) for name in ("alice", "bob", "carol")}
