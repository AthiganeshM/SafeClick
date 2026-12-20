"""Secure CLI helper to create or update a SafeClick admin/moderator account.

Usage:
    cd backend
    .venv/bin/python -m app.db.create_admin --username admin
(Password is entered interactively via getpass so it is never saved in shell history or source code.)
"""

import argparse
import getpass

from sqlalchemy import select

from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models import AdminUser


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or reset a SafeClick admin user.")
    parser.add_argument("--username", required=True, help="Admin username (min 3 chars)")
    parser.add_argument("--role", default="admin", choices=["admin", "moderator"])
    args = parser.parse_args()

    username = args.username.strip()
    if len(username) < 3:
        raise SystemExit("Username must be at least 3 characters.")

    password = getpass.getpass("Enter password (min 8 chars): ")
    if len(password) < 8:
        raise SystemExit("Password must be at least 8 characters.")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match.")

    with SessionLocal() as db:
        existing = db.scalar(select(AdminUser).where(AdminUser.username == username))
        if existing is None:
            db.add(
                AdminUser(
                    username=username,
                    password_hash=hash_password(password),
                    role=args.role,
                    is_active=True,
                )
            )
            action = "Created"
        else:
            existing.password_hash = hash_password(password)
            existing.role = args.role
            existing.is_active = True
            action = "Updated"
        db.commit()
    print(f"{action} SafeClick {args.role} account '{username}'.")


if __name__ == "__main__":
    main()
