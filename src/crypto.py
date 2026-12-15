"""Channel-scoped authenticated encryption (Fernet AES-CBC + HMAC-SHA256) and hash utilities."""

from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import ENCRYPTION_MASTER_KEY


@lru_cache(maxsize=32)
def _derive_channel_fernet(channel: str, master_key: str = ENCRYPTION_MASTER_KEY) -> Fernet:
    """Derive a deterministic, channel-isolated Fernet key via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"ai-secure-comm-portal-salt-v1",
        info=f"channel:{channel}".encode("utf-8"),
    )
    derived = hkdf.derive(master_key.encode("utf-8"))
    fernet_key = base64.urlsafe_b64encode(derived)
    return Fernet(fernet_key)


def get_key_fingerprint(channel: str) -> str:
    """Return a short SHA-256 fingerprint of the channel's derived key."""
    digest = hashlib.sha256(f"{ENCRYPTION_MASTER_KEY}:{channel}".encode("utf-8")).hexdigest()
    return digest[:12].upper()


def encrypt_message(plaintext: str, channel: str) -> str:
    """Encrypt a plaintext message for a specific channel using authenticated Fernet."""
    if not plaintext:
        raise ValueError("Plaintext message cannot be empty.")
    fernet = _derive_channel_fernet(channel)
    token = fernet.encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_message(ciphertext: str, channel: str) -> str:
    """Decrypt a Fernet ciphertext for a specific channel; raises InvalidToken if tampered."""
    fernet = _derive_channel_fernet(channel)
    try:
        plaintext_bytes = fernet.decrypt(ciphertext.encode("utf-8"))
        return plaintext_bytes.decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Decryption failed: invalid key or tampered ciphertext.") from exc


def compute_audit_hash(prev_hash: str, actor: str, action: str, details: str, timestamp: str) -> str:
    """Compute SHA-256 chained hash for tamper-evident audit logs."""
    payload = f"{prev_hash}|{actor}|{action}|{details}|{timestamp}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
