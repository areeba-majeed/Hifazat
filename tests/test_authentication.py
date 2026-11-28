"""Authentication & session security."""
from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import PASSWORDS, audit_rows, csrf, login, register


def _try_login(app, username, password):
    c = TestClient(app)
    return c, c.post("/login", data={"username": username, "password": password,
                                     "csrf_token": csrf(c, "/login")})


def test_wrong_password_and_unknown_user_give_same_message(app):
    register(app, "alice")
    _, r1 = _try_login(app, "alice", "wrong-password-123")
    _, r2 = _try_login(app, "nobody", "wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert "Invalid username or password" in r1.text and "Invalid username or password" in r2.text


def test_account_locks_after_repeated_failures(app):
    register(app, "alice")
    for _ in range(5):
        _try_login(app, "alice", "wrong-password-123")
    _, r = _try_login(app, "alice", PASSWORDS["alice"])      # correct password, but locked
    assert r.status_code == 401
    assert audit_rows(app, action="ACCOUNT_LOCKED")


def test_weak_password_rejected(app):
    c = TestClient(app)
    r = c.post("/register", data={"username": "dave", "password": "short", "confirm": "short",
                                  "csrf_token": csrf(c, "/register")})
    assert r.status_code == 400


def test_login_requires_csrf_token(app):
    register(app, "alice")
    c = TestClient(app)
    r = c.post("/login", data={"username": "alice", "password": PASSWORDS["alice"]})
    assert r.status_code == 403


def test_session_cookie_flags(app):
    register(app, "alice")
    c = TestClient(app)
    r = c.post("/login", data={"username": "alice", "password": PASSWORDS["alice"],
                               "csrf_token": csrf(c, "/login")}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_logout_invalidates_session_server_side(app):
    alice = register(app, "alice")
    token = alice.cookies.get("sdms_session")
    alice.post("/logout", data={"csrf_token": csrf(alice)})
    replay = TestClient(app, cookies={"sdms_session": token})
    assert replay.get("/dashboard").url.path == "/login"


def test_password_change_revokes_other_sessions(app):
    register(app, "alice")
    other = login(app, "alice")
    main = login(app, "alice")
    new = "Brand-New-Secret-9999"
    main.post("/account/password", data={"current": PASSWORDS["alice"], "password": new,
                                         "confirm": new, "csrf_token": csrf(main)})
    assert other.get("/dashboard").url.path == "/login"
    assert main.get("/dashboard").url.path == "/dashboard"


def test_security_headers_present(app):
    r = TestClient(app).get("/login")
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["referrer-policy"] == "no-referrer"
