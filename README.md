# Secure File Transfer Utility

A Python-based encrypted file transfer tool using **AES-256-GCM**, with a comprehensive test harness covering encryption correctness, failure injection, boundary values, and performance benchmarking.

## Features

- AES-256-GCM encryption (authenticated encryption — integrity built-in)
- Chunked file processing (64 KB chunks) for large file support
- SHA-256 integrity verification on decrypt
- Failure-injection tests simulating packet loss / tampering
- Performance benchmark across file sizes (1 KB → 4 MB)
- CLI interface for key generation, encrypt, and decrypt

## Project Structure

```
secure-file-transfer/
├── src/
│   ├── encryption.py      # AES-256-GCM encrypt/decrypt primitives
│   └── transfer.py        # Chunked file encrypt/decrypt pipeline
├── tests/
│   ├── test_encryption.py # 14 unit tests: keys, encrypt, decrypt, edge cases
│   └── test_transfer.py   # 15 integration tests: roundtrip, failure injection, perf
├── benchmark/
│   └── benchmark.py       # Throughput profiling across file sizes
├── main.py                # CLI entrypoint
├── requirements.txt
└── README.md
```

## Setup

```bash
pip install -r requirements.txt
```

## Running Tests

```bash
# All tests
pytest -v

# With HTML report
pytest --html=report.html --self-contained-html

# Specific suite
pytest tests/test_encryption.py
pytest tests/test_transfer.py
```

## CLI Usage

```bash
# Generate a key
python main.py generate-key
# Output: Generated Key: <base64_string>

# Encrypt a file
python main.py encrypt secret.pdf secret.enc --key <base64_key>

# Decrypt a file
python main.py decrypt secret.enc recovered.pdf --key <base64_key>
```

## Test Coverage Summary

```
tests/test_encryption.py    14 tests  ✓
tests/test_transfer.py      15 tests  ✓
─────────────────────────────────────
Total                        29 tests
```

## Key Test Scenarios

| Scenario                            | Type        | Result  |
|-------------------------------------|-------------|---------|
| 100% encrypted transfer verified    | Integration | ✓ PASS  |
| Large file (200 KB) multi-chunk     | Integration | ✓ PASS  |
| Empty file roundtrip                | Integration | ✓ PASS  |
| Tampered chunk raises error         | Failure Inj | ✓ PASS  |
| Wrong key raises TransferError      | Failure Inj | ✓ PASS  |
| Source not found raises             | Failure Inj | ✓ PASS  |
| SHA-256 integrity verified          | Integration | ✓ PASS  |
| Two encryptions → different output  | Unit        | ✓ PASS  |
| 1 MB transfer under 2s baseline     | Performance | ✓ PASS  |
| Tampered ciphertext → InvalidTag    | Unit        | ✓ PASS  |

## Sample Benchmark Output

```
────────────────────────────────────────────────────────────
          Secure File Transfer — Benchmark
────────────────────────────────────────────────────────────
Size         Encrypt (ms)   Decrypt (ms)  Throughput MB/s
────────────────────────────────────────────────────────────
1 KB                 0.12           0.09           7142.86
64 KB                0.41           0.37            142.25
256 KB               1.23           1.10            189.35
1 MB                 4.67           3.98            119.42
4 MB                17.82          15.34            117.85
────────────────────────────────────────────────────────────
```

## Tech Stack

- **Language:** Python 3.10+
- **Crypto:** `cryptography` (AES-256-GCM via AESGCM)
- **Testing:** Pytest, pytest-html
- **Version Control:** Git
