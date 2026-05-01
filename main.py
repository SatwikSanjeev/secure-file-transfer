"""
main.py — CLI for Secure File Transfer Utility

Usage:
  python main.py generate-key
  python main.py encrypt <src> <dst> --key <b64_key>
  python main.py decrypt <src> <dst> --key <b64_key>
"""
import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
from src.encryption import generate_key, key_to_b64, key_from_b64
from src.transfer import encrypt_file, decrypt_file, TransferError


def main():
    parser = argparse.ArgumentParser(
        prog="secure-transfer",
        description="AES-256-GCM Secure File Transfer Utility",
    )
    sub = parser.add_subparsers(dest="command")

    # generate-key
    sub.add_parser("generate-key", help="Generate and print a new AES-256 key (base64)")

    # encrypt
    enc_p = sub.add_parser("encrypt", help="Encrypt a file")
    enc_p.add_argument("src", help="Source file path")
    enc_p.add_argument("dst", help="Destination encrypted file path")
    enc_p.add_argument("--key", required=True, help="Base64-encoded AES-256 key")

    # decrypt
    dec_p = sub.add_parser("decrypt", help="Decrypt a file")
    dec_p.add_argument("src", help="Source encrypted file path")
    dec_p.add_argument("dst", help="Destination decrypted file path")
    dec_p.add_argument("--key", required=True, help="Base64-encoded AES-256 key")

    args = parser.parse_args()

    if args.command == "generate-key":
        key = generate_key()
        print(f"Generated Key (save securely):\n{key_to_b64(key)}")

    elif args.command == "encrypt":
        key = key_from_b64(args.key)
        try:
            meta = encrypt_file(args.src, args.dst, key)
            print(f"✓ Encrypted successfully")
            print(f"  Size:       {meta['original_size']:,} bytes")
            print(f"  Chunks:     {meta['chunk_count']}")
            print(f"  Time:       {meta['elapsed_ms']} ms")
            print(f"  Throughput: {meta['throughput_mbps']} MB/s")
            print(f"  SHA-256:    {meta['original_hash']}")
        except FileNotFoundError as e:
            print(f"✗ Error: {e}")
            sys.exit(1)

    elif args.command == "decrypt":
        key = key_from_b64(args.key)
        try:
            result = decrypt_file(args.src, args.dst, key)
            print(f"✓ Decrypted successfully")
            print(f"  Integrity:  {result['integrity']}")
            print(f"  Size:       {result['decrypted_size']:,} bytes")
            print(f"  Time:       {result['elapsed_ms']} ms")
        except TransferError as e:
            print(f"✗ Transfer Error: {e}")
            sys.exit(1)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
