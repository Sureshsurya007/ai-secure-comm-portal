"""SQLAlchemy database models for users, encrypted messages, anomaly events, and audit logs."""

from __future__ import annotations

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="operator")
    is_quarantined = db.Column(db.Boolean, default=False, nullable=False)
    failed_logins = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def verify_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class EncryptedMessage(db.Model):
    __tablename__ = "encrypted_messages"

    id = db.Column(db.Integer, primary_key=True)
    channel = db.Column(db.String(64), nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    sender_username = db.Column(db.String(64), nullable=False)
    sender_role = db.Column(db.String(32), nullable=False)
    ciphertext = db.Column(db.Text, nullable=False)
    key_fingerprint = db.Column(db.String(32), nullable=False)
    is_flagged = db.Column(db.Boolean, default=False, nullable=False)
    risk_score = db.Column(db.Float, default=0.0, nullable=False)
    severity = db.Column(db.String(16), default="LOW", nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)


class AnomalyEvent(db.Model):
    __tablename__ = "anomaly_events"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), nullable=False)
    event_type = db.Column(db.String(64), nullable=False)
    channel = db.Column(db.String(64), nullable=False)
    risk_score = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    reasons = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(64), nullable=False)
    action = db.Column(db.String(64), nullable=False)
    details = db.Column(db.Text, nullable=False)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow, nullable=False)
