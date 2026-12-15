# AI-Enabled Secure Communication Portal

An encrypted team communication platform built with **Python**, **Flask**, **Cryptography (Fernet AES-CBC + HMAC-SHA256)**, and **Scikit-Learn Isolation Forest** for real-time behavioral & payload anomaly detection, protected by **Role-Based Access Control (RBAC)** and tamper-evident **SHA-256 hash-chained audit logs**.

## Features

- **Channel-Scoped Authenticated Encryption**: Messages are encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256) with HKDF-SHA256 per-channel key derivation (`src/crypto.py`).
- **Real-Time Isolation Forest Anomaly Detection**: Evaluates every message, burst rate, failed login, payload entropy, sensitive/exfiltration keywords, off-hours activity, and unauthorized channel access in real time (`src/anomaly_detector.py`).
- **Role-Based Access Control (RBAC)**: Four distinct roles (`admin`, `analyst`, `operator`, `auditor`) with per-permission and per-channel ACL enforcement (`src/rbac.py`).
- **Security Operations & ML Dashboard**: Live anomaly telemetry, auto-quarantine after 5 failed logins, admin user/role management, and SHA-256 hash-chained audit logs.
- **JSON API**: `/api/health`, `/api/messages/<channel>`, and `/api/anomalies`.

## Demo RBAC Accounts

| Username | Password | Role | Access |
| :--- | :--- | :--- | :--- |
| `admin` | `Admin@2026` | `admin` | All channels, Anomaly Dashboard, User/Role Management |
| `analyst` | `Analyst@2026` | `analyst` | `#general`, `#incident-response`, `#threat-intel`, Anomaly Dashboard |
| `operator` | `Operator@2026` | `operator` | `#general`, `#incident-response` |
| `auditor` | `Auditor@2026` | `auditor` | Read-only `#general`, `#executive-brief`, Anomaly & Audit Logs |

## Quick Start

```bash
# 1. Activate virtual environment
.venv\Scripts\activate

# 2. Train & evaluate the Isolation Forest model
python train_anomaly_model.py

# 3. Run the Flask portal
python app.py

# 4. Run tests
pytest -v
```
