"""Configuration, RBAC policy matrix, and channel definitions."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
MODELS_DIR = BASE_DIR / "models"

INSTANCE_DIR.mkdir(exist_ok=True)
MODELS_DIR.mkdir(exist_ok=True)

SECRET_KEY = os.environ.get("PORTAL_SECRET_KEY", "dev-portal-secret-change-in-prod-2026")
ENCRYPTION_MASTER_KEY = os.environ.get(
    "PORTAL_MASTER_KEY", "ai-secure-comm-portal-master-key-2026"
)
SQLALCHEMY_DATABASE_URI = f"sqlite:///{INSTANCE_DIR / 'portal.db'}"
MODEL_PATH = MODELS_DIR / "isolation_forest.joblib"

# Role-Based Access Control (RBAC) Matrix
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "read_messages",
        "send_messages",
        "view_anomalies",
        "manage_users",
        "view_audit_logs",
    },
    "analyst": {
        "read_messages",
        "send_messages",
        "view_anomalies",
        "view_audit_logs",
    },
    "operator": {
        "read_messages",
        "send_messages",
    },
    "auditor": {
        "read_messages",
        "view_anomalies",
        "view_audit_logs",
    },
}

# Channel Access Control List (channel slug -> metadata & allowed roles)
CHANNELS: dict[str, dict[str, object]] = {
    "general": {
        "name": "General Operations",
        "description": "Organization-wide encrypted announcements and coordination.",
        "roles": {"admin", "analyst", "operator", "auditor"},
    },
    "incident-response": {
        "name": "Incident Response",
        "description": "Active security incident triage and containment channel.",
        "roles": {"admin", "analyst", "operator"},
    },
    "threat-intel": {
        "name": "Threat Intelligence",
        "description": "IOCs, malware telemetry, and Isolation Forest alerts.",
        "roles": {"admin", "analyst"},
    },
    "executive-brief": {
        "name": "Executive & Compliance Brief",
        "description": "Board-level security posture and compliance audit summaries.",
        "roles": {"admin", "auditor"},
    },
}
