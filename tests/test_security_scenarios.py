"""Part 3 - Security testing & adversarial demonstration.

One test class per scenario in the brief. Run:  pytest -v
"""
from __future__ import annotations

import sqlite3
import uuid

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import crypto
from tests.conftest import (
    audit_rows, csrf, make_admin, raw_db, share, upload,
)

SECRET = b"TOP SECRET: launch codes 1234"


# ------------------------------------------------------------ baseline
class TestBaseline:
    def test_upload_download_roundtrip(self, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        r = alice.get(f"/documents/{doc}/download")
        assert r.status_code == 200 and r.content == SECRET
        assert r.headers["content-type"] == "application/octet-stream"
        assert "attachment" in r.headers["content-disposition"]

    def test_upload_with_empty_title_uses_filename(self, users):
        alice = users["alice"]
        r = alice.post("/documents", data={"title": "", "csrf_token": csrf(alice)},
                       files={"file": ("notes.txt", SECRET, "text/plain")})
        assert r.status_code == 200 and "notes.txt" in r.text

    def test_missing_form_field_gives_error_page_not_json(self, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        r = alice.post(f"/documents/{doc}/share", data={"csrf_token": csrf(alice)})
        assert r.status_code == 400 and "{\"detail\"" not in r.text

    def test_verify_reports_intact(self, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        assert "Integrity check: INTACT" in alice.get(f"/documents/{doc}/verify").text


# ---------------------------------------- Scenario 1: unauthorized access
class TestS1UnauthorizedAccess:
    def test_user_without_permission_is_denied_everywhere(self, app, users):
        doc = upload(users["alice"], SECRET)
        bob = users["bob"]
        for path in (f"/documents/{doc}", f"/documents/{doc}/download", f"/documents/{doc}/verify"):
            r = bob.get(path)
            assert r.status_code == 404, path
            assert SECRET not in r.content
        denied = audit_rows(app, actor_name="bob", outcome="DENIED", target=doc)
        assert len(denied) == 3

    def test_unauthenticated_request_redirects_to_login(self, app, users):
        from fastapi.testclient import TestClient
        doc = upload(users["alice"], SECRET)
        r = TestClient(app).get(f"/documents/{doc}/download")
        assert r.url.path == "/login" and SECRET not in r.content

    def test_admin_cannot_read_user_documents(self, app, users):
        doc = upload(users["alice"], SECRET)
        admin = make_admin(app)
        assert admin.get(f"/documents/{doc}/download").status_code == 404


# ---------------------------------------- Scenario 2: identifier manipulation
class TestS2IdentifierManipulation:
    def test_swapping_document_id_in_every_route_fails(self, app, users):
        alice_doc = upload(users["alice"], SECRET)
        bob = users["bob"]
        upload(bob, b"bob's own file")      # bob is a legitimate owner of something
        token = csrf(bob)
        attempts = [
            ("get", f"/documents/{alice_doc}/download", None),
            ("post", f"/documents/{alice_doc}/delete", {"csrf_token": token}),
            ("post", f"/documents/{alice_doc}/share",
             {"csrf_token": token, "username": "bob", "role": "editor", "expires_days": 0}),
            ("post", f"/documents/{alice_doc}/links", {"csrf_token": token, "hours": 1, "max_uses": 1}),
        ]
        for method, path, data in attempts:
            r = getattr(bob, method)(path, data=data) if data else bob.get(path)
            assert r.status_code == 404, path
        r = bob.post(f"/documents/{alice_doc}/versions", data={"csrf_token": token},
                     files={"file": ("x.txt", b"overwrite", "text/plain")})
        assert r.status_code == 404
        # Alice's document is unchanged
        assert users["alice"].get(f"/documents/{alice_doc}/download").content == SECRET

    def test_no_existence_oracle(self, users):
        """A real-but-forbidden id and a random id give identical responses."""
        alice_doc = upload(users["alice"], SECRET)
        bob = users["bob"]
        real = bob.get(f"/documents/{alice_doc}")
        fake = bob.get(f"/documents/{uuid.uuid4()}")
        assert real.status_code == fake.status_code == 404
        assert real.text == fake.text

    def test_permission_id_from_another_document_cannot_be_revoked(self, app, users):
        alice, bob = users["alice"], users["bob"]
        a_doc = upload(alice, SECRET)
        share(alice, a_doc, "carol")
        perm_id = raw_db(app).execute("SELECT id FROM permissions").fetchone()[0]
        b_doc = upload(bob, b"bob doc")
        r = bob.post(f"/documents/{b_doc}/permissions/{perm_id}/revoke", data={"csrf_token": csrf(bob)})
        assert r.status_code == 404
        assert raw_db(app).execute("SELECT count(*) FROM permissions").fetchone()[0] == 1


# ---------------------------------------- Scenario 3: storage exposure
class TestS3StorageExposure:
    def test_blobs_contain_no_plaintext_and_random_names(self, app, users):
        upload(users["alice"], SECRET, title="Budget", filename="budget.txt")
        blobs = list(app.state.settings.blob_dir.iterdir())
        assert len(blobs) == 1
        data = blobs[0].read_bytes()
        assert SECRET not in data and b"TOP SECRET" not in data
        assert "budget" not in blobs[0].name.lower()
        assert len(data) == len(SECRET) + 12 + 16      # nonce + GCM tag overhead only

    def test_database_holds_no_plaintext_keys_or_passwords(self, app, users):
        upload(users["alice"], SECRET)
        raw = app.state.settings.db_path.read_bytes()
        assert SECRET not in raw
        assert b"Orchid-Lamp-Test-0001" not in raw
        con = raw_db(app)
        pw_hash = con.execute("SELECT password_hash FROM users WHERE username='alice'").fetchone()[0]
        assert pw_hash.startswith("$argon2id$")
        tok = users["alice"].cookies.get("sdms_session")
        assert tok.encode() not in raw                              # only hashes of tokens
        assert con.execute("SELECT count(*) FROM sessions WHERE token_hash=?",
                           (crypto.token_hash(tok),)).fetchone()[0] == 1

    def test_stolen_blob_and_db_useless_without_master_key(self, app, users):
        doc = upload(users["alice"], SECRET)
        con = raw_db(app)
        blob_name, wrapped = con.execute(
            "SELECT blob_name, wrapped_dek FROM document_versions").fetchone()
        blob = (app.state.settings.blob_dir / blob_name).read_bytes()
        attacker_guess_key = AESGCM.generate_key(bit_length=256)
        with pytest.raises(crypto.IntegrityError):
            crypto.decrypt_document(attacker_guess_key, blob, wrapped, doc, 1)
        # ...while the legitimate key (kept outside the data area) works
        assert crypto.decrypt_document(app.state.keys.master_key, blob, wrapped, doc, 1) == SECRET


# ---------------------------------------- Scenario 4: document modification
class TestS4DocumentModification:
    def _blob_path(self, app):
        name = raw_db(app).execute("SELECT blob_name FROM document_versions").fetchone()[0]
        return app.state.settings.blob_dir / name

    def test_bit_flip_in_storage_is_detected_and_not_served(self, app, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        p = self._blob_path(app)
        data = bytearray(p.read_bytes())
        data[20] ^= 0x01
        p.write_bytes(bytes(data))

        page = alice.get(f"/documents/{doc}/verify").text
        assert "TAMPERING DETECTED" in page
        r = alice.get(f"/documents/{doc}/download")
        assert r.status_code == 409 and SECRET not in r.content
        assert audit_rows(app, action="INTEGRITY_FAILURE", outcome="ALERT")

    def test_editing_recorded_digest_in_db_is_detected(self, app, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        con = raw_db(app)
        con.execute("UPDATE document_versions SET sha256=?", ("f" * 64,))
        con.commit()
        assert "TAMPERING DETECTED" in alice.get(f"/documents/{doc}/verify").text
        assert alice.get(f"/documents/{doc}/download").status_code == 409

    def test_swapping_in_another_documents_ciphertext_is_detected(self, app, users):
        alice = users["alice"]
        d1 = upload(alice, SECRET)
        d2 = upload(alice, b"other document")
        con = raw_db(app)
        b1 = con.execute("SELECT blob_name FROM document_versions WHERE document_id=?", (d1,)).fetchone()[0]
        b2 = con.execute("SELECT blob_name FROM document_versions WHERE document_id=?", (d2,)).fetchone()[0]
        blobs = app.state.settings.blob_dir
        (blobs / b1).write_bytes((blobs / b2).read_bytes())
        assert alice.get(f"/documents/{d1}/download").status_code == 409

    def test_deleted_blob_is_reported(self, app, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        self._blob_path(app).unlink()
        assert "TAMPERING DETECTED" in alice.get(f"/documents/{doc}/verify").text


# ---------------------------------------- Scenario 5: privilege misuse
class TestS5PrivilegeMisuse:
    def test_viewer_cannot_edit_share_or_delete(self, app, users):
        alice, bob = users["alice"], users["bob"]
        doc = upload(alice, SECRET)
        share(alice, doc, "bob", "viewer")
        assert bob.get(f"/documents/{doc}/download").content == SECRET   # allowed: read
        t = csrf(bob)
        assert bob.post(f"/documents/{doc}/versions", data={"csrf_token": t},
                        files={"file": ("x", b"evil", "text/plain")}).status_code == 404
        assert bob.post(f"/documents/{doc}/share", data={"csrf_token": t, "username": "carol",
                        "role": "editor", "expires_days": 0}).status_code == 404
        assert bob.post(f"/documents/{doc}/delete", data={"csrf_token": t}).status_code == 404
        assert alice.get(f"/documents/{doc}/download").content == SECRET

    def test_editor_can_update_but_not_delete_or_share(self, app, users):
        alice, carol = users["alice"], users["carol"]
        doc = upload(alice, SECRET)
        share(alice, doc, "carol", "editor")
        t = csrf(carol)
        r = carol.post(f"/documents/{doc}/versions", data={"csrf_token": t},
                       files={"file": ("v2.txt", b"version two", "text/plain")})
        assert r.status_code == 200
        assert carol.post(f"/documents/{doc}/delete", data={"csrf_token": t}).status_code == 404
        assert carol.post(f"/documents/{doc}/links", data={"csrf_token": t, "hours": 1,
                          "max_uses": 1}).status_code == 404

    def test_normal_user_cannot_use_admin_functions(self, app, users):
        bob = users["bob"]
        assert bob.get("/admin").status_code == 403
        assert bob.get("/admin/audit").status_code == 403
        assert bob.post("/admin/users/1/disable", data={"csrf_token": csrf(bob)}).status_code == 403
        assert audit_rows(app, actor_name="bob", action="ADMIN_ACCESS", outcome="DENIED")

    def test_forged_cross_site_request_without_csrf_token_is_rejected(self, users):
        alice = users["alice"]
        doc = upload(alice, SECRET)
        r = alice.post(f"/documents/{doc}/delete", data={})
        assert r.status_code == 403
        assert alice.get(f"/documents/{doc}/download").status_code == 200

    def test_repeated_denials_raise_security_alert(self, app, users):
        doc = upload(users["alice"], SECRET)
        for _ in range(5):
            users["bob"].get(f"/documents/{doc}/download")
        assert audit_rows(app, action="SUSPICIOUS_ACTIVITY", outcome="ALERT")


# ---------------------------------------- Scenario 6: permission revocation
class TestS6PermissionRevocation:
    def test_revoked_user_loses_access_on_next_request(self, app, users):
        alice, bob = users["alice"], users["bob"]
        doc = upload(alice, SECRET)
        share(alice, doc, "bob")
        assert bob.get(f"/documents/{doc}/download").status_code == 200
        perm_id = raw_db(app).execute("SELECT id FROM permissions").fetchone()[0]
        alice.post(f"/documents/{doc}/permissions/{perm_id}/revoke", data={"csrf_token": csrf(alice)})
        assert bob.get(f"/documents/{doc}/download").status_code == 404
        assert doc not in bob.get("/dashboard").text
        assert audit_rows(app, action="PERMISSION_REVOKE", outcome="SUCCESS")

    def test_expired_grant_is_treated_as_no_grant(self, app, users):
        alice, bob = users["alice"], users["bob"]
        doc = upload(alice, SECRET)
        share(alice, doc, "bob", days=1)
        con = raw_db(app)
        con.execute("UPDATE permissions SET expires_at='2000-01-01 00:00:00'")
        con.commit()
        assert bob.get(f"/documents/{doc}/download").status_code == 404

    def test_share_link_limits_and_revocation(self, app, users):
        from fastapi.testclient import TestClient
        alice = users["alice"]
        doc = upload(alice, SECRET)
        page = alice.post(f"/documents/{doc}/links",
                          data={"csrf_token": csrf(alice), "hours": 1, "max_uses": 2}).text
        url = page.split("http://testserver/s/")[1].split("<")[0].strip()
        anon = TestClient(app)
        assert anon.get(f"/s/{url}").content == SECRET
        # token is stored hashed only
        assert url.encode() not in app.state.settings.db_path.read_bytes()
        link_id = raw_db(app).execute("SELECT id FROM share_links").fetchone()[0]
        alice.post(f"/documents/{doc}/links/{link_id}/revoke", data={"csrf_token": csrf(alice)})
        assert anon.get(f"/s/{url}").status_code == 404

    def test_share_link_use_limit(self, app, users):
        from fastapi.testclient import TestClient
        alice = users["alice"]
        doc = upload(alice, SECRET)
        page = alice.post(f"/documents/{doc}/links",
                          data={"csrf_token": csrf(alice), "hours": 1, "max_uses": 1}).text
        token = page.split("http://testserver/s/")[1].split("<")[0].strip()
        anon = TestClient(app)
        assert anon.get(f"/s/{token}").status_code == 200
        assert anon.get(f"/s/{token}").status_code == 404

    def test_limitation_already_downloaded_copy_survives_revocation(self, app, users):
        """Documented limitation: revocation cannot recall bytes already downloaded."""
        alice, bob = users["alice"], users["bob"]
        doc = upload(alice, SECRET)
        share(alice, doc, "bob")
        local_copy = bob.get(f"/documents/{doc}/download").content
        perm_id = raw_db(app).execute("SELECT id FROM permissions").fetchone()[0]
        alice.post(f"/documents/{doc}/permissions/{perm_id}/revoke", data={"csrf_token": csrf(alice)})
        assert local_copy == SECRET   # still in Bob's hands - mitigated only by audit trail
        assert audit_rows(app, actor_name="bob", action="DOC_DOWNLOAD")


# ---------------------------------------- Scenario 7: audit tampering
class TestS7AuditTampering:
    def _setup(self, app, users):
        doc = upload(users["alice"], SECRET)
        users["bob"].get(f"/documents/{doc}/download")        # a DENIED record
        assert app.state.audit.verify()["ok"]
        return raw_db(app)

    def test_db_triggers_block_normal_update_and_delete(self, app, users):
        con = self._setup(app, users)
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            con.execute("UPDATE audit_log SET outcome='SUCCESS' WHERE outcome='DENIED'")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            con.execute("DELETE FROM audit_log WHERE id=1")

    @staticmethod
    def _drop_triggers(con):
        con.execute("DROP TRIGGER audit_no_update")
        con.execute("DROP TRIGGER audit_no_delete")

    def test_modified_record_is_detected(self, app, users):
        con = self._setup(app, users)
        self._drop_triggers(con)
        con.execute("UPDATE audit_log SET outcome='SUCCESS', actor_name='alice' WHERE outcome='DENIED'")
        con.commit()
        result = app.state.audit.verify()
        assert not result["ok"] and any("modified" in p for p in result["problems"])

    def test_deleted_record_is_detected(self, app, users):
        con = self._setup(app, users)
        self._drop_triggers(con)
        con.execute("DELETE FROM audit_log WHERE id=2")
        con.commit()
        result = app.state.audit.verify()
        assert not result["ok"] and any("missing" in p for p in result["problems"])

    def test_truncating_newest_records_is_detected_by_anchor(self, app, users):
        con = self._setup(app, users)
        self._drop_triggers(con)
        last = con.execute("SELECT max(id) FROM audit_log").fetchone()[0]
        con.execute("DELETE FROM audit_log WHERE id=?", (last,))
        con.commit()
        result = app.state.audit.verify()
        assert not result["ok"] and any("anchor" in p for p in result["problems"])

    def test_admin_ui_shows_tampering(self, app, users):
        con = self._setup(app, users)
        self._drop_triggers(con)
        con.execute("DELETE FROM audit_log WHERE id=1")
        con.commit()
        admin = make_admin(app)
        assert "TAMPERING DETECTED" in admin.get("/admin/audit?verify=1").text

    def test_logs_never_contain_secrets(self, app, users):
        upload(users["alice"], SECRET)
        con = raw_db(app)
        blob = " ".join(str(r) for r in con.execute("SELECT * FROM audit_log"))
        assert "TOP SECRET" not in blob and "-Test-000" not in blob
