"""Part 3, scenario 7 - AUDIT TAMPERING (attacker with direct DB file access).

    python -m scripts.tamper_audit --mode modify|delete|truncate [--id N]

Step 1 shows the database triggers refusing the change.
Step 2 plays a stronger attacker who drops the triggers and edits anyway.
Then open Admin -> Audit log -> "Verify log integrity" in the application.
"""
from __future__ import annotations

import argparse
import sqlite3

from app.config import Settings


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["modify", "delete", "truncate"], default="modify")
    ap.add_argument("--id", type=int, help="record id (default: a DENIED record or #2)")
    args = ap.parse_args()
    con = sqlite3.connect(Settings.from_env().db_path)

    rid = args.id
    if rid is None:
        row = con.execute("SELECT id FROM audit_log WHERE outcome='DENIED' ORDER BY id LIMIT 1").fetchone()
        rid = row[0] if row else 2

    print("Step 1: try to change audit record via normal SQL ...")
    try:
        con.execute("UPDATE audit_log SET outcome='SUCCESS' WHERE id=?", (rid,))
        con.commit()
        print("   (unexpected) update succeeded")
    except sqlite3.DatabaseError as exc:
        print(f"   blocked by database trigger: {exc}")

    print("Step 2: attacker with file access drops the triggers and tampers ...")
    con.execute("DROP TRIGGER IF EXISTS audit_no_update")
    con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
    if args.mode == "modify":
        con.execute("UPDATE audit_log SET outcome='SUCCESS', actor_name='alice' WHERE id=?", (rid,))
        print(f"   rewrote record #{rid} (outcome -> SUCCESS, actor -> alice)")
    elif args.mode == "delete":
        con.execute("DELETE FROM audit_log WHERE id=?", (rid,))
        print(f"   deleted record #{rid}")
    else:
        last = con.execute("SELECT max(id) FROM audit_log").fetchone()[0]
        con.execute("DELETE FROM audit_log WHERE id > ?", (last - 3,))
        print(f"   deleted the newest 3 records (#{last - 2}..#{last})")
    con.commit()
    con.close()
    print("Done. Restart the app (it re-creates the triggers) and run 'Verify log integrity'.")


if __name__ == "__main__":
    main()
