"""
Unit Tests: Encryption Module
Tests: key generation, encrypt/decrypt correctness, integrity, edge cases
"""
import pytest
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.encryption import (
    generate_key, encrypt, decrypt,
    key_to_b64, key_from_b64,
    KEY_SIZE_BYTES, NONCE_SIZE_BYTES,
)
from cryptography.exceptions import InvalidTag


class TestKeyGeneration:
    def test_key_is_correct_length(self):
        key = generate_key()
        assert len(key) == KEY_SIZE_BYTES  # 32 bytes = AES-256

    def test_keys_are_unique(self):
        keys = {generate_key() for _ in range(100)}
        assert len(keys) == 100  # All 100 keys must be unique

    def test_key_is_bytes(self):
        assert isinstance(generate_key(), bytes)


class TestEncryptDecrypt:
    def setup_method(self):
        self.key = generate_key()

    def test_encrypt_returns_ciphertext_and_nonce(self):
        result = encrypt(b"hello world", self.key)
        assert "ciphertext" in result
        assert "nonce" in result

    def test_ciphertext_differs_from_plaintext(self):
        payload = b"sensitive data"
        result = encrypt(payload, self.key)
        assert result["ciphertext"] != payload

    def test_nonce_is_correct_length(self):
        result = encrypt(b"test", self.key)
        assert len(result["nonce"]) == NONCE_SIZE_BYTES

    def test_decrypt_recovers_plaintext(self):
        payload = b"Satwik's secret file content"
        result = encrypt(payload, self.key)
        recovered = decrypt(result["ciphertext"], result["nonce"], self.key)
        assert recovered == payload

    def test_decrypt_with_wrong_key_raises(self):
        result = encrypt(b"data", self.key)
        wrong_key = generate_key()
        with pytest.raises(InvalidTag):
            decrypt(result["ciphertext"], result["nonce"], wrong_key)

    def test_tampered_ciphertext_raises(self):
        result = encrypt(b"important data", self.key)
        tampered = bytes([result["ciphertext"][0] ^ 0xFF]) + result["ciphertext"][1:]
        with pytest.raises(InvalidTag):
            decrypt(tampered, result["nonce"], self.key)

    def test_two_encryptions_of_same_data_differ(self):
        """Each encryption uses a fresh nonce — ciphertexts must differ."""
        r1 = encrypt(b"same data", self.key)
        r2 = encrypt(b"same data", self.key)
        assert r1["nonce"] != r2["nonce"]
        assert r1["ciphertext"] != r2["ciphertext"]

    def test_encrypt_large_payload(self):
        large = os.urandom(1024 * 1024)  # 1 MB
        result = encrypt(large, self.key)
        recovered = decrypt(result["ciphertext"], result["nonce"], self.key)
        assert recovered == large

    def test_encrypt_empty_bytes(self):
        result = encrypt(b"", self.key)
        recovered = decrypt(result["ciphertext"], result["nonce"], self.key)
        assert recovered == b""

    def test_wrong_key_size_raises(self):
        with pytest.raises(ValueError):
            encrypt(b"data", b"short-key")

    def test_wrong_nonce_size_raises(self):
        result = encrypt(b"data", self.key)
        with pytest.raises(ValueError):
            decrypt(result["ciphertext"], b"bad", self.key)

    def test_non_bytes_input_raises(self):
        with pytest.raises(TypeError):
            encrypt("string not bytes", self.key)


class TestKeySerialisation:
    def test_key_roundtrip_base64(self):
        key = generate_key()
        assert key_from_b64(key_to_b64(key)) == key

    def test_b64_key_is_string(self):
        assert isinstance(key_to_b64(generate_key()), str)
