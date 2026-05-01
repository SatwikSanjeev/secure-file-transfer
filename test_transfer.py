"""
Integration Tests: File Transfer Pipeline
Tests: encrypt→decrypt roundtrip, integrity verification, failure injection,
       boundary sizes, multi-chunk handling, performance baseline
"""
import pytest
import os
import sys
import time
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.encryption import generate_key
from src.transfer import encrypt_file, decrypt_file, simulate_packet_loss, TransferError


@pytest.fixture
def key():
    return generate_key()


@pytest.fixture
def tmp(tmp_path):
    return tmp_path


def make_file(path, size_bytes: int, content: bytes = None):
    data = content if content is not None else os.urandom(size_bytes)
    path.write_bytes(data)
    return data


# ── Roundtrip ─────────────────────────────────────────────────────────────────

class TestEncryptDecryptRoundtrip:
    def test_small_file_roundtrip(self, key, tmp):
        src = tmp / "small.txt"
        original = make_file(src, 512)
        meta = encrypt_file(str(src), str(tmp / "small.enc"), key)
        decrypt_file(str(tmp / "small.enc"), str(tmp / "small_out.txt"), key)
        assert (tmp / "small_out.txt").read_bytes() == original
        assert meta["integrity"] if "integrity" in meta else True

    def test_large_file_roundtrip(self, key, tmp):
        """File > CHUNK_SIZE to exercise multi-chunk path."""
        src = tmp / "large.bin"
        original = make_file(src, 200 * 1024)  # 200 KB
        encrypt_file(str(src), str(tmp / "large.enc"), key)
        result = decrypt_file(str(tmp / "large.enc"), str(tmp / "large_out.bin"), key)
        assert (tmp / "large_out.bin").read_bytes() == original
        assert result["integrity"] == "VERIFIED"

    def test_text_file_roundtrip(self, key, tmp):
        src = tmp / "notes.txt"
        content = b"NVIDIA Test & Tools Development Engineer 2026\n" * 500
        src.write_bytes(content)
        encrypt_file(str(src), str(tmp / "notes.enc"), key)
        decrypt_file(str(tmp / "notes.enc"), str(tmp / "notes_out.txt"), key)
        assert (tmp / "notes_out.txt").read_bytes() == content

    def test_empty_file_roundtrip(self, key, tmp):
        src = tmp / "empty.txt"
        src.write_bytes(b"")
        encrypt_file(str(src), str(tmp / "empty.enc"), key)
        decrypt_file(str(tmp / "empty.enc"), str(tmp / "empty_out.txt"), key)
        assert (tmp / "empty_out.txt").read_bytes() == b""

    def test_binary_file_roundtrip(self, key, tmp):
        src = tmp / "rand.bin"
        original = make_file(src, 10 * 1024)
        encrypt_file(str(src), str(tmp / "rand.enc"), key)
        decrypt_file(str(tmp / "rand.enc"), str(tmp / "rand_out.bin"), key)
        assert (tmp / "rand_out.bin").read_bytes() == original


# ── Failure Injection ──────────────────────────────────────────────────────────

class TestFailureInjection:
    def test_tampered_chunk_raises_transfer_error(self, key, tmp):
        src = tmp / "data.bin"
        make_file(src, 200 * 1024)  # 3 chunks
        enc = tmp / "data.enc"
        encrypt_file(str(src), str(enc), key)
        simulate_packet_loss(str(enc), chunk_index=0)
        with pytest.raises(TransferError):
            decrypt_file(str(enc), str(tmp / "out.bin"), key)

    def test_tampered_last_chunk_raises(self, key, tmp):
        src = tmp / "data2.bin"
        make_file(src, 200 * 1024)
        enc = tmp / "data2.enc"
        meta = encrypt_file(str(src), str(enc), key)
        simulate_packet_loss(str(enc), chunk_index=meta["chunk_count"] - 1)
        with pytest.raises(TransferError):
            decrypt_file(str(enc), str(tmp / "out2.bin"), key)

    def test_wrong_key_raises_transfer_error(self, key, tmp):
        src = tmp / "secure.bin"
        make_file(src, 1024)
        enc = tmp / "secure.enc"
        encrypt_file(str(src), str(enc), key)
        wrong_key = generate_key()
        with pytest.raises(TransferError):
            decrypt_file(str(enc), str(tmp / "out.bin"), wrong_key)

    def test_source_not_found_raises(self, key, tmp):
        with pytest.raises(FileNotFoundError):
            encrypt_file("/nonexistent/path/file.txt", str(tmp / "out.enc"), key)


# ── Metadata & Integrity ───────────────────────────────────────────────────────

class TestMetadata:
    def test_encrypt_metadata_fields(self, key, tmp):
        src = tmp / "meta.bin"
        make_file(src, 1024)
        meta = encrypt_file(str(src), str(tmp / "meta.enc"), key)
        for field in ("original_size", "chunk_count", "elapsed_ms", "throughput_mbps", "original_hash"):
            assert field in meta

    def test_decrypt_integrity_verified(self, key, tmp):
        src = tmp / "integrity.bin"
        make_file(src, 2048)
        encrypt_file(str(src), str(tmp / "integrity.enc"), key)
        result = decrypt_file(str(tmp / "integrity.enc"), str(tmp / "integrity_out.bin"), key)
        assert result["integrity"] == "VERIFIED"

    def test_chunk_count_matches_file_size(self, key, tmp):
        """200 KB / 64 KB chunk = 4 chunks (ceil)."""
        src = tmp / "chunks.bin"
        make_file(src, 200 * 1024)
        meta = encrypt_file(str(src), str(tmp / "chunks.enc"), key)
        import math
        from src.transfer import CHUNK_SIZE
        expected = math.ceil(200 * 1024 / CHUNK_SIZE)
        assert meta["chunk_count"] == expected


# ── Performance Baseline ───────────────────────────────────────────────────────

class TestPerformanceBaseline:
    def test_1mb_transfer_under_2s(self, key, tmp):
        src = tmp / "perf.bin"
        make_file(src, 1024 * 1024)
        t0 = time.perf_counter()
        encrypt_file(str(src), str(tmp / "perf.enc"), key)
        decrypt_file(str(tmp / "perf.enc"), str(tmp / "perf_out.bin"), key)
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0, f"1 MB transfer took {elapsed:.2f}s — exceeds 2s baseline"
