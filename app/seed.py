"""Seed default users on first startup."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.db_models import User

logger = logging.getLogger(__name__)

_DEFAULT_USERS = [
    ("admin", "Admin@123", "admin"),
    ("viewer", "Viewer@123", "viewer"),
]


def seed_users(db: Session) -> None:
    for username, password, role in _DEFAULT_USERS:
        exists = db.query(User).filter(User.username == username).first()
        if exists is None:
            db.add(User(
                username=username,
                password_hash=hash_password(password),
                role=role,
                must_change_password=True,
            ))
            logger.info("Seeded default user %s", username)
    db.commit()
