"""
transfer.py — Secure file transfer utility.
Handles: chunked read, encrypt, write and decrypt/verify pipeline.
"""
import os
import json
import hashlib
import time
from pathlib import Path
from src.encryption import generate_key, encrypt, decrypt

CHUNK_SIZE = 64 * 1024  # 64 KB chunks


class TransferError(Exception):
    """Raised on transfer or integrity failure."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_file(src_path: str, dst_path: str, key: bytes) -> dict:
    """
    Read a file, encrypt it in chunks, and write an encrypted bundle to dst_path.

    Bundle format (JSON envelope):
      {
        "chunks": [ { "nonce": <b64>, "ciphertext": <b64> }, ... ],
        "original_hash": <sha256 of plaintext>,
        "original_size": <int>,
        "chunk_count": <int>
      }

    Returns metadata dict with timing and integrity info.
    """
    src = Path(src_path)
    if not src.exists():
        raise FileNotFoundError(f"Source file not found: {src_path}")

    plaintext = src.read_bytes()
    original_hash = _sha256(plaintext)
    original_size = len(plaintext)

    t0 = time.perf_counter()

    import base64
    chunks = []
    for i in range(0, len(plaintext), CHUNK_SIZE):
        chunk = plaintext[i: i + CHUNK_SIZE]
        result = encrypt(chunk, key)
        chunks.append({
            "nonce": base64.b64encode(result["nonce"]).decode(),
            "ciphertext": base64.b64encode(result["ciphertext"]).decode(),
        })

    elapsed = time.perf_counter() - t0

    bundle = {
        "chunks": chunks,
        "original_hash": original_hash,
        "original_size": original_size,
        "chunk_count": len(chunks),
    }

    Path(dst_path).write_text(json.dumps(bundle))

    return {
        "original_size": original_size,
        "chunk_count": len(chunks),
        "elapsed_ms": round(elapsed * 1000, 2),
        "throughput_mbps": round((original_size / 1024 / 1024) / max(elapsed, 1e-9), 2),
        "original_hash": original_hash,
    }


def decrypt_file(src_path: str, dst_path: str, key: bytes) -> dict:
    """
    Read an encrypted bundle, decrypt it, verify SHA-256 integrity, and write plaintext.

    Raises TransferError on integrity mismatch.
    Returns metadata dict with verification result and timing.
    """
    import base64
    from cryptography.exceptions import InvalidTag

    bundle_text = Path(src_path).read_text()
    bundle = json.loads(bundle_text)

    t0 = time.perf_counter()

    plaintext_chunks = []
    for i, chunk in enumerate(bundle["chunks"]):
        nonce = base64.b64decode(chunk["nonce"])
        ciphertext = base64.b64decode(chunk["ciphertext"])
        try:
            plaintext_chunks.append(decrypt(ciphertext, nonce, key))
        except InvalidTag:
            raise TransferError(f"Integrity check FAILED on chunk {i}. File may be tampered.")

    plaintext = b"".join(plaintext_chunks)
    elapsed = time.perf_counter() - t0

    # Integrity verification
    computed_hash = _sha256(plaintext)
    expected_hash = bundle["original_hash"]

    if computed_hash != expected_hash:
        raise TransferError(
            f"SHA-256 mismatch after decryption.\n"
            f"  Expected: {expected_hash}\n"
            f"  Got:      {computed_hash}"
        )

    Path(dst_path).write_bytes(plaintext)

    return {
        "decrypted_size": len(plaintext),
        "chunk_count": bundle["chunk_count"],
        "elapsed_ms": round(elapsed * 1000, 2),
        "integrity": "VERIFIED" if computed_hash == expected_hash else "FAILED",
    }


def simulate_packet_loss(src_path: str, chunk_index: int):
    """
    Test helper: corrupt a specific chunk's ciphertext to simulate packet loss / tampering.
    Used in failure-injection tests.
    """
    import base64
    bundle = json.loads(Path(src_path).read_text())
    if chunk_index >= len(bundle["chunks"]):
        raise IndexError(f"Chunk index {chunk_index} out of range.")

    bad_ciphertext = base64.b64encode(b"\x00" * 32).decode()
    bundle["chunks"][chunk_index]["ciphertext"] = bad_ciphertext
    Path(src_path).write_text(json.dumps(bundle))
