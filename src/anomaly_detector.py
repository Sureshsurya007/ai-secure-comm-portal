"""Real-time behavioral & payload anomaly detection using scikit-learn Isolation Forest."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from config import MODEL_PATH

FEATURE_NAMES = [
    "hour_of_day",
    "msg_length",
    "msgs_last_5min",
    "failed_auth_count",
    "sensitive_keyword_hits",
    "shannon_entropy",
    "restricted_channel_attempt",
    "off_hours_flag",
]

SENSITIVE_KEYWORDS = {
    "password",
    "secret",
    "token",
    "apikey",
    "api_key",
    "private_key",
    "exfil",
    "dump",
    "bypass",
    "sudo",
    "drop table",
    "select *",
    "union select",
    "backdoor",
    "ransom",
}


@dataclass
class AnomalyResult:
    is_anomaly: bool
    risk_score: float
    decision_score: float
    severity: str
    reasons: list[str]
    features: dict[str, float]


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) to detect encoded/encrypted exfiltration blobs."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    entropy = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
    return round(entropy, 3)


def count_sensitive_keywords(text: str) -> int:
    lowered = text.lower()
    return sum(1 for kw in SENSITIVE_KEYWORDS if kw in lowered)


def extract_features(
    text: str,
    hour_of_day: int,
    msgs_last_5min: int = 1,
    failed_auth_count: int = 0,
    restricted_channel_attempt: int = 0,
) -> np.ndarray:
    """Extract the 8-dimensional behavioral & payload feature vector."""
    off_hours = 1 if (hour_of_day < 6 or hour_of_day > 22) else 0
    return np.array(
        [
            float(hour_of_day),
            float(len(text)),
            float(msgs_last_5min),
            float(failed_auth_count),
            float(count_sensitive_keywords(text)),
            float(shannon_entropy(text)),
            float(restricted_channel_attempt),
            float(off_hours),
        ],
        dtype=np.float64,
    )


def generate_behavioral_dataset(
    n_normal: int = 1800,
    n_anomaly: int = 200,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Generate labeled normal and anomalous communication telemetry for training & evaluation."""
    rng = np.random.default_rng(seed)

    # Normal corporate communication (business hours, moderate length, low burst, clean text)
    normal_hours = rng.integers(8, 20, size=n_normal)
    normal = np.column_stack(
        [
            normal_hours,
            rng.normal(loc=95, scale=35, size=n_normal).clip(12, 260),
            rng.poisson(lam=1.8, size=n_normal).clip(1, 5),
            rng.choice([0, 1], size=n_normal, p=[0.96, 0.04]),
            np.zeros(n_normal),
            rng.normal(loc=3.9, scale=0.35, size=n_normal).clip(2.8, 4.7),
            np.zeros(n_normal),
            np.zeros(n_normal),
        ]
    )
    y_normal = np.ones(n_normal, dtype=int)  # +1 = normal

    # Anomalous profiles: split across 4 distinct threat patterns
    k = n_anomaly // 4
    rem = n_anomaly - 3 * k

    # 1. Off-hours high-entropy data exfiltration
    a1_hours = rng.choice([0, 1, 2, 3, 4, 23], size=k)
    a1 = np.column_stack(
        [
            a1_hours,
            rng.uniform(450, 1600, size=k),
            rng.integers(3, 12, size=k),
            rng.integers(0, 3, size=k),
            rng.integers(1, 4, size=k),
            rng.uniform(5.0, 6.2, size=k),
            rng.choice([0, 1], size=k, p=[0.4, 0.6]),
            np.ones(k),
        ]
    )

    # 2. Burst / flooding spam & credential stuffing
    a2 = np.column_stack(
        [
            rng.integers(0, 24, size=k),
            rng.uniform(40, 300, size=k),
            rng.integers(12, 35, size=k),
            rng.integers(3, 10, size=k),
            rng.integers(0, 2, size=k),
            rng.uniform(3.5, 4.9, size=k),
            rng.choice([0, 1], size=k, p=[0.5, 0.5]),
            rng.choice([0, 1], size=k, p=[0.5, 0.5]),
        ]
    )

    # 3. Unauthorized channel probing + SQLi/secret exfil keywords
    a3 = np.column_stack(
        [
            rng.integers(0, 24, size=k),
            rng.uniform(120, 600, size=k),
            rng.integers(4, 15, size=k),
            rng.integers(2, 8, size=k),
            rng.integers(2, 5, size=k),
            rng.uniform(4.2, 5.5, size=k),
            np.ones(k),
            rng.choice([0, 1], size=k, p=[0.4, 0.6]),
        ]
    )

    # 4. Late-night anomalous large payload
    a4_hours = rng.choice([0, 1, 2, 3, 4, 5, 23], size=rem)
    a4 = np.column_stack(
        [
            a4_hours,
            rng.uniform(500, 1800, size=rem),
            rng.integers(5, 18, size=rem),
            rng.integers(1, 6, size=rem),
            rng.integers(1, 4, size=rem),
            rng.uniform(4.8, 6.0, size=rem),
            np.ones(rem),
            np.ones(rem),
        ]
    )

    anomalies = np.vstack([a1, a2, a3, a4])
    y_anomaly = -np.ones(n_anomaly, dtype=int)  # -1 = anomaly

    X = np.vstack([normal, anomalies])
    y = np.concatenate([y_normal, y_anomaly])
    return X, y


def train_and_evaluate_model(model_path: Path = MODEL_PATH) -> dict[str, Any]:
    """Train the Isolation Forest pipeline, evaluate on held-out split, and persist artifact."""
    X, y = generate_behavioral_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42
    )

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=200,
                    contamination=0.10,
                    max_samples="auto",
                    random_state=42,
                ),
            ),
        ]
    )
    # Fit on training set (unsupervised Isolation Forest)
    pipeline.fit(X_train)

    y_pred = pipeline.predict(X_test)
    # Convert (+1 normal, -1 anomaly) -> (0 normal, 1 anomaly) for standard classification metrics
    y_true_bin = (y_test == -1).astype(int)
    y_pred_bin = (y_pred == -1).astype(int)

    metrics = {
        "accuracy": round(float(accuracy_score(y_true_bin, y_pred_bin) * 100.0), 2),
        "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0) * 100.0), 2),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0) * 100.0), 2),
        "f1_score": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0) * 100.0), 2),
        "test_samples": int(len(y_test)),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "metrics": metrics, "feature_names": FEATURE_NAMES}, model_path)
    return metrics


class RealTimeAnomalyDetector:
    """Thread-safe wrapper around the persisted Isolation Forest pipeline."""

    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        self.model_path = model_path
        if not self.model_path.exists():
            train_and_evaluate_model(self.model_path)
        bundle = joblib.load(self.model_path)
        self.pipeline: Pipeline = bundle["pipeline"]
        self.metrics: dict[str, Any] = bundle["metrics"]

    def score_event(
        self,
        text: str,
        hour_of_day: int,
        msgs_last_5min: int = 1,
        failed_auth_count: int = 0,
        restricted_channel_attempt: int = 0,
    ) -> AnomalyResult:
        """Score a live message/access event in real time."""
        vec = extract_features(
            text=text,
            hour_of_day=hour_of_day,
            msgs_last_5min=msgs_last_5min,
            failed_auth_count=failed_auth_count,
            restricted_channel_attempt=restricted_channel_attempt,
        )
        vec_2d = vec.reshape(1, -1)
        pred = int(self.pipeline.predict(vec_2d)[0])
        decision = float(self.pipeline.decision_function(vec_2d)[0])

        # Map decision_function (typically [-0.3, +0.3]) to [0, 100] risk score
        risk_score = round(float(np.clip((0.18 - decision) / 0.42 * 100.0, 2.0, 99.0)), 1)
        is_anomaly = pred == -1

        if risk_score >= 80:
            severity = "CRITICAL"
        elif risk_score >= 60:
            severity = "HIGH"
        elif risk_score >= 35:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        feat_dict = dict(zip(FEATURE_NAMES, [round(float(v), 2) for v in vec]))
        reasons: list[str] = []
        if feat_dict["msgs_last_5min"] >= 8:
            reasons.append(f"High message burst rate ({int(feat_dict['msgs_last_5min'])} msgs / 5m)")
        if feat_dict["failed_auth_count"] >= 2:
            reasons.append(f"Elevated failed auth attempts ({int(feat_dict['failed_auth_count'])})")
        if feat_dict["sensitive_keyword_hits"] >= 1:
            reasons.append(f"Sensitive/exfiltration keywords detected ({int(feat_dict['sensitive_keyword_hits'])})")
        if feat_dict["shannon_entropy"] >= 4.8:
            reasons.append(f"High payload entropy ({feat_dict['shannon_entropy']:.2f} bits/char)")
        if feat_dict["restricted_channel_attempt"] >= 1:
            reasons.append("Unauthorized channel access attempt")
        if feat_dict["off_hours_flag"] >= 1:
            reasons.append(f"Off-hours activity ({int(feat_dict['hour_of_day']):02d}:00)")
        if not reasons:
            reasons.append("Normal behavioral & payload profile" if not is_anomaly else "Multivariate Isolation Forest outlier")

        return AnomalyResult(
            is_anomaly=is_anomaly,
            risk_score=risk_score,
            decision_score=round(decision, 4),
            severity=severity,
            reasons=reasons,
            features=feat_dict,
        )
