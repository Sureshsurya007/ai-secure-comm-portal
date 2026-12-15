"""Flask application for the AI-Enabled Secure Communication Portal."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from config import CHANNELS, MODEL_PATH, ROLE_PERMISSIONS, SECRET_KEY, SQLALCHEMY_DATABASE_URI
from src.anomaly_detector import RealTimeAnomalyDetector
from src.crypto import compute_audit_hash, decrypt_message, encrypt_message, get_key_fingerprint
from src.models import AnomalyEvent, AuditLog, EncryptedMessage, User, db
from src.rbac import (
    can_access_channel,
    get_authorized_channels,
    has_permission,
    login_required,
    require_permission,
)


def _record_audit(actor: str, action: str, details: str) -> None:
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    prev_hash = last.entry_hash if last else "GENESIS"
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ts_str = now.isoformat()
    entry_hash = compute_audit_hash(prev_hash, actor, action, details, ts_str)
    db.session.add(
        AuditLog(
            actor=actor,
            action=action,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )
    )


def _seed_demo_data() -> None:
    if User.query.first() is not None:
        return

    demo_users = [
        ("admin", "Admin@2026", "admin"),
        ("analyst", "Analyst@2026", "analyst"),
        ("operator", "Operator@2026", "operator"),
        ("auditor", "Auditor@2026", "auditor"),
    ]
    for uname, pwd, role in demo_users:
        u = User(username=uname, role=role)
        u.set_password(pwd)
        db.session.add(u)
    db.session.commit()

    admin_user = User.query.filter_by(username="admin").first()
    if admin_user:
        welcome_plain = "Secure channel initialized. All messages are AES-CBC + HMAC-SHA256 encrypted at rest."
        msg = EncryptedMessage(
            channel="general",
            sender_id=admin_user.id,
            sender_username=admin_user.username,
            sender_role=admin_user.role,
            ciphertext=encrypt_message(welcome_plain, "general"),
            key_fingerprint=get_key_fingerprint("general"),
            is_flagged=False,
            risk_score=8.5,
            severity="LOW",
        )
        db.session.add(msg)
        _record_audit("system", "INIT_PORTAL", "Seeded demo RBAC accounts and encrypted welcome message.")
        db.session.commit()


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["SQLALCHEMY_DATABASE_URI"] = SQLALCHEMY_DATABASE_URI
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    model_path = Path(app.config.get("MODEL_PATH", MODEL_PATH))
    detector = RealTimeAnomalyDetector(model_path=model_path)
    app.extensions["anomaly_detector"] = detector

    with app.app_context():
        db.create_all()
        _seed_demo_data()

    @app.context_processor
    def inject_globals():
        role = session.get("role", "")
        return {
            "current_user": session.get("username"),
            "current_role": role,
            "has_permission": lambda perm: has_permission(role, perm),
        }

    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("portal", channel="general"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = User.query.filter_by(username=username).first()

            if user and user.is_quarantined:
                flash("Account is quarantined due to anomalous activity. Contact an Admin.", "danger")
                return render_template("login.html"), 403

            if user and user.verify_password(password):
                user.failed_logins = 0
                session["user_id"] = user.id
                session["username"] = user.username
                session["role"] = user.role
                _record_audit(user.username, "LOGIN_SUCCESS", f"Role={user.role}")
                db.session.commit()
                return redirect(url_for("portal", channel="general"))

            if user:
                user.failed_logins += 1
                now_hour = datetime.now().hour
                res = detector.score_event(
                    text="failed login attempt",
                    hour_of_day=now_hour,
                    msgs_last_5min=1,
                    failed_auth_count=user.failed_logins,
                    restricted_channel_attempt=0,
                )
                if res.is_anomaly or user.failed_logins >= 5:
                    db.session.add(
                        AnomalyEvent(
                            username=user.username,
                            event_type="AUTH_ANOMALY",
                            channel="auth",
                            risk_score=res.risk_score,
                            severity=res.severity,
                            reasons="; ".join(res.reasons),
                        )
                    )
                    if user.failed_logins >= 5:
                        user.is_quarantined = True
                _record_audit(username, "LOGIN_FAILED", f"Failed count={user.failed_logins}")
                db.session.commit()

            flash("Invalid username or password.", "danger")
            return render_template("login.html"), 401

        return render_template("login.html")

    @app.route("/logout")
    def logout():
        actor = session.get("username", "anonymous")
        if "username" in session:
            _record_audit(actor, "LOGOUT", "Session terminated")
            db.session.commit()
        session.clear()
        return redirect(url_for("login"))

    @app.route("/portal")
    @app.route("/portal/<channel>")
    @login_required
    def portal(channel: str = "general"):
        role = session.get("role", "")
        username = session.get("username", "")

        if channel not in CHANNELS:
            abort(404)

        if not can_access_channel(role, channel):
            res = detector.score_event(
                text=f"unauthorized channel access {channel}",
                hour_of_day=datetime.now().hour,
                msgs_last_5min=1,
                failed_auth_count=0,
                restricted_channel_attempt=1,
            )
            db.session.add(
                AnomalyEvent(
                    username=username,
                    event_type="RBAC_VIOLATION",
                    channel=channel,
                    risk_score=res.risk_score,
                    severity=res.severity,
                    reasons=f"Role '{role}' attempted to access restricted channel '{channel}'",
                )
            )
            _record_audit(username, "RBAC_DENIED", f"Denied channel={channel} for role={role}")
            db.session.commit()
            abort(403)

        auth_channels = get_authorized_channels(role)
        raw_msgs = (
            EncryptedMessage.query.filter_by(channel=channel)
            .order_by(EncryptedMessage.created_at.asc())
            .all()
        )
        decrypted_msgs = []
        for m in raw_msgs:
            try:
                body = decrypt_message(m.ciphertext, channel)
            except ValueError:
                body = "[DECRYPTION ERROR: TAMPERED PAYLOAD]"
            decrypted_msgs.append(
                {
                    "id": m.id,
                    "sender_username": m.sender_username,
                    "sender_role": m.sender_role,
                    "body": body,
                    "ciphertext_preview": m.ciphertext[:36] + "...",
                    "key_fingerprint": m.key_fingerprint,
                    "is_flagged": m.is_flagged,
                    "risk_score": m.risk_score,
                    "severity": m.severity,
                    "created_at": m.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                }
            )

        return render_template(
            "portal.html",
            channel=channel,
            channel_meta=CHANNELS[channel],
            channels=auth_channels,
            messages=decrypted_msgs,
            can_send=has_permission(role, "send_messages"),
        )

    @app.route("/portal/<channel>/send", methods=["POST"])
    @login_required
    @require_permission("send_messages")
    def send_message(channel: str):
        role = session.get("role", "")
        username = session.get("username", "")
        user = db.session.get(User, session["user_id"])

        if user is None or user.is_quarantined:
            session.clear()
            return redirect(url_for("login"))

        if not can_access_channel(role, channel):
            abort(403)

        plaintext = request.form.get("message", "").strip()
        if not plaintext:
            flash("Message cannot be empty.", "warning")
            return redirect(url_for("portal", channel=channel))

        five_min_ago = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)
        recent_count = EncryptedMessage.query.filter(
            EncryptedMessage.sender_id == user.id,
            EncryptedMessage.created_at >= five_min_ago,
        ).count()

        res = detector.score_event(
            text=plaintext,
            hour_of_day=datetime.now().hour,
            msgs_last_5min=recent_count + 1,
            failed_auth_count=user.failed_logins,
            restricted_channel_attempt=0,
        )

        ciphertext = encrypt_message(plaintext, channel)
        msg = EncryptedMessage(
            channel=channel,
            sender_id=user.id,
            sender_username=username,
            sender_role=role,
            ciphertext=ciphertext,
            key_fingerprint=get_key_fingerprint(channel),
            is_flagged=res.is_anomaly,
            risk_score=res.risk_score,
            severity=res.severity,
        )
        db.session.add(msg)

        if res.is_anomaly:
            db.session.add(
                AnomalyEvent(
                    username=username,
                    event_type="MESSAGE_ANOMALY",
                    channel=channel,
                    risk_score=res.risk_score,
                    severity=res.severity,
                    reasons="; ".join(res.reasons),
                )
            )
            flash(
                f"⚠️ Real-time Isolation Forest flagged this message (Risk: {res.risk_score}%, {res.severity}).",
                "warning",
            )

        _record_audit(
            username,
            "SEND_ENCRYPTED_MSG",
            f"channel={channel}, risk={res.risk_score}, flagged={res.is_anomaly}",
        )
        db.session.commit()
        return redirect(url_for("portal", channel=channel))

    @app.route("/dashboard")
    @login_required
    @require_permission("view_anomalies")
    def dashboard():
        anomalies = AnomalyEvent.query.order_by(AnomalyEvent.created_at.desc()).limit(50).all()
        audits = AuditLog.query.order_by(AuditLog.id.desc()).limit(30).all()
        users = User.query.order_by(User.id.asc()).all()
        total_msgs = EncryptedMessage.query.count()
        flagged_msgs = EncryptedMessage.query.filter_by(is_flagged=True).count()
        quarantined_count = User.query.filter_by(is_quarantined=True).count()

        return render_template(
            "dashboard.html",
            anomalies=anomalies,
            audits=audits,
            users=users,
            total_msgs=total_msgs,
            flagged_msgs=flagged_msgs,
            quarantined_count=quarantined_count,
            model_metrics=detector.metrics,
            roles=list(ROLE_PERMISSIONS.keys()),
        )

    @app.route("/admin/users/<int:user_id>/toggle-quarantine", methods=["POST"])
    @login_required
    @require_permission("manage_users")
    def toggle_quarantine(user_id: int):
        target = db.session.get(User, user_id)
        if not target:
            abort(404)
        if target.username == session.get("username"):
            flash("Cannot quarantine your own active admin session.", "warning")
            return redirect(url_for("dashboard"))

        target.is_quarantined = not target.is_quarantined
        if not target.is_quarantined:
            target.failed_logins = 0
        state = "QUARANTINED" if target.is_quarantined else "RESTORED"
        _record_audit(session["username"], f"USER_{state}", f"target={target.username}")
        db.session.commit()
        flash(f"User '{target.username}' is now {state}.", "info")
        return redirect(url_for("dashboard"))

    @app.route("/admin/users/<int:user_id>/role", methods=["POST"])
    @login_required
    @require_permission("manage_users")
    def update_user_role(user_id: int):
        target = db.session.get(User, user_id)
        new_role = request.form.get("role", "").strip()
        if not target or new_role not in ROLE_PERMISSIONS:
            abort(400)
        old_role = target.role
        target.role = new_role
        _record_audit(session["username"], "ROLE_CHANGED", f"{target.username}: {old_role} -> {new_role}")
        db.session.commit()
        flash(f"Updated '{target.username}' role to {new_role}.", "info")
        return redirect(url_for("dashboard"))

    # --- JSON API Endpoints ---
    @app.route("/api/health")
    def api_health():
        return jsonify({"status": "ok", "model_metrics": detector.metrics})

    @app.route("/api/messages/<channel>")
    @login_required
    def api_messages(channel: str):
        role = session.get("role", "")
        if not can_access_channel(role, channel):
            return jsonify({"error": "Forbidden for your role"}), 403
        msgs = EncryptedMessage.query.filter_by(channel=channel).order_by(EncryptedMessage.id.asc()).all()
        return jsonify(
            [
                {
                    "id": m.id,
                    "channel": m.channel,
                    "sender": m.sender_username,
                    "role": m.sender_role,
                    "message": decrypt_message(m.ciphertext, channel),
                    "key_fingerprint": m.key_fingerprint,
                    "is_flagged": m.is_flagged,
                    "risk_score": m.risk_score,
                    "severity": m.severity,
                    "created_at": m.created_at.isoformat(),
                }
                for m in msgs
            ]
        )

    @app.route("/api/anomalies")
    @login_required
    @require_permission("view_anomalies")
    def api_anomalies():
        events = AnomalyEvent.query.order_by(AnomalyEvent.id.desc()).limit(50).all()
        return jsonify(
            [
                {
                    "id": e.id,
                    "username": e.username,
                    "event_type": e.event_type,
                    "channel": e.channel,
                    "risk_score": e.risk_score,
                    "severity": e.severity,
                    "reasons": e.reasons,
                    "created_at": e.created_at.isoformat(),
                }
                for e in events
            ]
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=False)
