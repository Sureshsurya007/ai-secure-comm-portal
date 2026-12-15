"""Role-Based Access Control (RBAC) policy enforcement and Flask route decorators."""

from __future__ import annotations

from functools import wraps
from typing import Callable

from flask import abort, jsonify, redirect, request, session, url_for

from config import CHANNELS, ROLE_PERMISSIONS


def has_permission(role: str, permission: str) -> bool:
    """Check whether a role grants a specific permission."""
    return permission in ROLE_PERMISSIONS.get(role, set())


def can_access_channel(role: str, channel: str) -> bool:
    """Check whether a role is authorized to access a given communication channel."""
    meta = CHANNELS.get(channel)
    if not meta:
        return False
    allowed_roles: set[str] = meta["roles"]  # type: ignore[assignment]
    return role in allowed_roles


def get_authorized_channels(role: str) -> dict[str, dict[str, object]]:
    """Return only the channels accessible to the given role."""
    return {slug: meta for slug, meta in CHANNELS.items() if role in meta["roles"]}  # type: ignore[operator]


def login_required(view: Callable) -> Callable:
    """Ensure the user is authenticated and not quarantined."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def require_permission(permission: str) -> Callable:
    """Decorator enforcing RBAC permission on a Flask route."""

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            role = session.get("role", "")
            if not has_permission(role, permission):
                if request.path.startswith("/api/"):
                    return jsonify({"error": f"Forbidden: missing permission '{permission}'"}), 403
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
