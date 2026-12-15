"""Automated tests for Encryption, RBAC, Isolation Forest Anomaly Detection, and Flask Portal."""

from __future__ import annotations

import pytest

from app import create_app
from src.anomaly_detector import RealTimeAnomalyDetector, train_and_evaluate_model
from src.crypto import decrypt_message, encrypt_message
from src.models import EncryptedMessage, db
from src.rbac import can_access_channel, has_permission


def test_fernet_encryption_and_tamper_detection() -> None:
    secret_msg = "Rotate database credentials at 18:00 IST."
    ct = encrypt_message(secret_msg, "incident-response")
    assert secret_msg not in ct
    assert decrypt_message(ct, "incident-response") == secret_msg

    # Wrong channel key must fail
    with pytest.raises(ValueError):
        decrypt_message(ct, "general")

    # Tampered ciphertext must fail HMAC verification
    tampered = ct[:-4] + "AAAA"
    with pytest.raises(ValueError):
        decrypt_message(tampered, "incident-response")


def test_rbac_permissions_and_channel_acl() -> None:
    assert has_permission("admin", "manage_users")
    assert has_permission("analyst", "view_anomalies")
    assert not has_permission("operator", "view_anomalies")
    assert not has_permission("auditor", "send_messages")

    assert can_access_channel("analyst", "threat-intel")
    assert not can_access_channel("operator", "threat-intel")
    assert can_access_channel("auditor", "executive-brief")
    assert not can_access_channel("analyst", "executive-brief")


def test_isolation_forest_accuracy_and_scoring(tmp_path) -> None:
    model_file = tmp_path / "iforest.joblib"
    metrics = train_and_evaluate_model(model_path=model_file)
    assert metrics["accuracy"] >= 90.0

    detector = RealTimeAnomalyDetector(model_path=model_file)
    normal_res = detector.score_event(
        text="Team standup completed, deploying patch 1.4.2 to staging.",
        hour_of_day=14,
        msgs_last_5min=1,
        failed_auth_count=0,
        restricted_channel_attempt=0,
    )
    assert not normal_res.is_anomaly

    attack_res = detector.score_event(
        text="dump password secret token bypass sudo drop table " + "A9x!Q2#z" * 40,
        hour_of_day=2,
        msgs_last_5min=20,
        failed_auth_count=6,
        restricted_channel_attempt=1,
    )
    assert attack_res.is_anomaly
    assert attack_res.risk_score >= 60.0


def test_flask_portal_end_to_end(tmp_path) -> None:
    db_file = tmp_path / "test_portal.db"
    model_file = tmp_path / "iforest.joblib"
    app = create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "MODEL_PATH": str(model_file),
        }
    )
    client = app.test_client()

    # Unauthenticated redirect
    assert client.get("/portal/general").status_code == 302

    # Login as operator
    resp = client.post(
        "/login",
        data={"username": "operator", "password": "Operator@2026"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"General Operations" in resp.data

    # Operator cannot access threat-intel (403) or anomaly dashboard (403)
    assert client.get("/portal/threat-intel").status_code == 403
    assert client.get("/dashboard").status_code == 403

    # Operator sends encrypted message in general
    send_resp = client.post(
        "/portal/general/send",
        data={"message": "Perimeter firewall rules verified."},
        follow_redirects=True,
    )
    assert send_resp.status_code == 200
    assert b"Perimeter firewall rules verified." in send_resp.data

    # Verify DB stores ciphertext, not plaintext
    with app.app_context():
        stored = EncryptedMessage.query.order_by(EncryptedMessage.id.desc()).first()
        assert stored is not None
        assert "Perimeter firewall" not in stored.ciphertext

    # Login as analyst and view anomaly dashboard (should include the RBAC violation from operator)
    client.get("/logout")
    client.post("/login", data={"username": "analyst", "password": "Analyst@2026"})
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert b"RBAC_VIOLATION" in dash_resp.data

    with app.app_context():
        db.session.remove()
        db.engine.dispose()
