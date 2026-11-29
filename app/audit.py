"""Tamper-evident audit trail.

Each record stores prev_hash (the previous record's entry_hash) and
entry_hash = HMAC-SHA256(audit_key, canonical(record fields + prev_hash)).

Detects:
  * modification of any field           -> entry_hash mismatch
  * deletion of a record in the middle  -> id gap + prev_hash mismatch
  * deletion of the newest records      -> mismatch with the signed anchor
    (keys/audit_anchor.json, stored outside the database)
  * forging a new record                -> impossible without audit.key

Never logged: passwords, keys, tokens, document contents.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select

from .crypto import KeyRing, constant_eq, hmac_hex
from .models import AuditLog

GENESIS = "0" * 64
_lock = threading.Lock()


def _canonical(row_id: int, ts: str, actor_id, actor_name: str, action: str, target: str,
               outcome: str, ip: str, details: str, prev_hash: str) -> bytes:
    return json.dumps(
        [row_id, ts, actor_id, actor_name, action, target, outcome, ip, details, prev_hash],
        separators=(",", ":"), ensure_ascii=True,
    ).encode()


def _compute(keys: KeyRing, row: AuditLog) -> str:
    return hmac_hex(keys.audit_key, _canonical(
        row.id, row.ts, row.actor_id, row.actor_name, row.action, row.target,
        row.outcome, row.ip, row.details, row.prev_hash))


def _write_anchor(keys: KeyRing, path: Path, last_id: int, last_hash: str) -> None:
    mac = hmac_hex(keys.audit_key, f"anchor|{last_id}|{last_hash}".encode())
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"last_id": last_id, "last_hash": last_hash, "mac": mac}))
    tmp.replace(path)


class AuditLogger:
    def __init__(self, session_factory, keys: KeyRing, anchor_path: Path):
        self.session_factory = session_factory
        self.keys = keys
        self.anchor_path = anchor_path

    def record(self, action: str, outcome: str = "SUCCESS", *, actor=None,
               actor_name: str | None = None, target: str = "-", ip: str = "-",
               details: dict[str, Any] | None = None) -> None:
        """Append one record in its own transaction (so denials are kept even
        when the surrounding request fails)."""
        details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
        with _lock, self.session_factory() as db:
            last = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
            row = AuditLog(
                id=(last.id + 1) if last else 1,
                ts=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                actor_id=getattr(actor, "id", None),
                actor_name=actor_name or getattr(actor, "username", None) or "anonymous",
                action=action, target=str(target), outcome=outcome, ip=ip or "-",
                details=details_json,
                prev_hash=last.entry_hash if last else GENESIS,
                entry_hash="",
            )
            row.entry_hash = _compute(self.keys, row)
            db.add(row)
            db.commit()
            _write_anchor(self.keys, self.anchor_path, row.id, row.entry_hash)

    def verify(self) -> dict:
        problems: list[str] = []
        checked = 0
        expected_id, expected_prev = 1, GENESIS
        last_id, last_hash = 0, GENESIS
        with self.session_factory() as db:
            for row in db.scalars(select(AuditLog).order_by(AuditLog.id)):
                checked += 1
                if row.id != expected_id:
                    problems.append(f"Records #{expected_id}..#{row.id - 1} are missing (deleted).")
                if row.prev_hash != expected_prev:
                    problems.append(f"Chain broken at record #{row.id}: previous-hash link does not match.")
                if not constant_eq(_compute(self.keys, row), row.entry_hash):
                    problems.append(f"Record #{row.id} was modified (HMAC mismatch).")
                expected_id, expected_prev = row.id + 1, row.entry_hash
                last_id, last_hash = row.id, row.entry_hash

        if self.anchor_path.exists():
            try:
                anchor = json.loads(self.anchor_path.read_text())
                mac_ok = constant_eq(
                    hmac_hex(self.keys.audit_key,
                             f"anchor|{anchor['last_id']}|{anchor['last_hash']}".encode()),
                    anchor["mac"])
            except (ValueError, KeyError):
                anchor, mac_ok = None, False
            if not mac_ok:
                problems.append("Audit anchor file is corrupt or was forged.")
            elif anchor["last_id"] != last_id or anchor["last_hash"] != last_hash:
                problems.append(
                    f"Log does not match the anchor: anchor expects last record "
                    f"#{anchor['last_id']} but log ends at #{last_id} (records removed or replaced).")
        elif checked:
            problems.append("Audit anchor file is missing.")

        return {"ok": not problems, "checked": checked, "problems": problems,
                "last_id": last_id}
