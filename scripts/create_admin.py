"""Create (or promote) an administrator account interactively.

    python -m scripts.create_admin
"""
from getpass import getpass

from sqlalchemy import select

from app.crypto import hash_password
from app.factory import create_app
from app.models import User


def main() -> None:
    state = create_app().state
    username = input("Admin username: ").strip()
    password = getpass("Password (min 12 chars): ")
    if len(password) < state.settings.min_password_length or password != getpass("Confirm: "):
        raise SystemExit("Password too short or does not match.")
    with state.SessionLocal() as db:
        u = db.scalar(select(User).where(User.username == username))
        if u is None:
            u = User(username=username, password_hash=hash_password(password), role="admin")
            db.add(u)
        else:
            u.role, u.password_hash = "admin", hash_password(password)
        db.commit()
        state.audit.record("ADMIN_CREATED", actor_name="cli", target=f"user:{u.id}")
    print(f"Administrator '{username}' is ready.")


if __name__ == "__main__":
    main()
