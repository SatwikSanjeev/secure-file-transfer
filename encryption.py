"""
encryption.py — AES-GCM symmetric encryption using Python's cryptography library.
Provides: key generation, encrypt, decrypt, integrity verification.
"""
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_SIZE_BYTES = 32   # AES-256
NONCE_SIZE_BYTES = 12  # 96-bit nonce (GCM standard)


def generate_key() -> bytes:
    """Generate a cryptographically secure 256-bit AES key."""
    return os.urandom(KEY_SIZE_BYTES)


def encrypt(data: bytes, key: bytes) -> dict:
    """
    Encrypt data using AES-256-GCM.

    Returns a dict with:
      - ciphertext (bytes): encrypted payload + authentication tag
      - nonce (bytes): one-time nonce used for encryption
    """
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Key must be {KEY_SIZE_BYTES} bytes (AES-256).")
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")

    nonce = os.urandom(NONCE_SIZE_BYTES)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    return {"ciphertext": ciphertext, "nonce": nonce}


def decrypt(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext.
    Raises cryptography.exceptions.InvalidTag if integrity check fails.
    """
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Key must be {KEY_SIZE_BYTES} bytes.")
    if len(nonce) != NONCE_SIZE_BYTES:
        raise ValueError(f"Nonce must be {NONCE_SIZE_BYTES} bytes.")

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


def key_to_b64(key: bytes) -> str:
    """Encode key as base64 string for storage/transport."""
    return base64.b64encode(key).decode("utf-8")


def key_from_b64(b64_key: str) -> bytes:
    """Decode base64 string back to key bytes."""
    return base64.b64decode(b64_key.encode("utf-8"))
