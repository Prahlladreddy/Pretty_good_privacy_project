import argparse
import json
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[reportMissingImports]
    from cryptography.hazmat.primitives.asymmetric import padding, rsa  # type: ignore[reportMissingImports]
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[reportMissingImports]
except ModuleNotFoundError as exc:
    print("Missing dependency: cryptography")
    print("Install it with: python -m pip install -r requirements.txt")
    raise SystemExit(1) from exc


def generate_rsa_keypair(private_key_path: Path, public_key_path: Path, key_size: int = 2048) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path.write_bytes(private_bytes)
    public_key_path.write_bytes(public_bytes)


def load_public_key(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def load_private_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def encrypt_file(input_file: Path, public_key_file: Path, output_prefix: str) -> None:
    plaintext = input_file.read_bytes()
    public_key = load_public_key(public_key_file)

    # Session key is a one-time random key for symmetric encryption.
    session_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(session_key)
    nonce = os.urandom(12)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

    encrypted_session_key = public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    output_prefix_path = Path(output_prefix)
    data_path = output_prefix_path.with_suffix(".bin")
    session_key_path = output_prefix_path.with_name(output_prefix_path.name + "_session_key.bin")
    metadata_path = output_prefix_path.with_name(output_prefix_path.name + "_metadata.json")

    data_path.write_bytes(ciphertext_with_tag)
    session_key_path.write_bytes(encrypted_session_key)
    metadata = {"nonce_hex": nonce.hex(), "algorithm": "AES-256-GCM", "key_transport": "RSA-OAEP-SHA256"}
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"Encrypted file written to: {data_path}")
    print(f"Encrypted session key written to: {session_key_path}")
    print(f"Metadata written to: {metadata_path}")


def decrypt_file(
    encrypted_file: Path,
    encrypted_session_key_file: Path,
    metadata_file: Path,
    private_key_file: Path,
    output_file: Path,
) -> None:
    private_key = load_private_key(private_key_file)
    encrypted_session_key = encrypted_session_key_file.read_bytes()
    ciphertext_with_tag = encrypted_file.read_bytes()
    metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    nonce = bytes.fromhex(metadata["nonce_hex"])

    session_key = private_key.decrypt(
        encrypted_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aesgcm = AESGCM(session_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    output_file.write_bytes(plaintext)
    print(f"Decrypted file written to: {output_file}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PGP-like hybrid encryption simulator.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    keys_parser = subparsers.add_parser("generate-keys", help="Generate RSA key pair.")
    keys_parser.add_argument("--private", required=True, type=Path, help="Path to output private key PEM.")
    keys_parser.add_argument("--public", required=True, type=Path, help="Path to output public key PEM.")
    keys_parser.add_argument("--size", type=int, default=2048, help="RSA key size in bits (default: 2048).")

    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt file using hybrid encryption.")
    encrypt_parser.add_argument("--input", required=True, type=Path, help="Input plaintext file.")
    encrypt_parser.add_argument("--public-key", required=True, type=Path, help="Recipient RSA public key PEM.")
    encrypt_parser.add_argument(
        "--output-prefix",
        required=True,
        help="Output prefix used to create .bin, _session_key.bin, and _metadata.json files.",
    )

    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt a previously encrypted file.")
    decrypt_parser.add_argument("--encrypted-file", required=True, type=Path, help="Encrypted data file.")
    decrypt_parser.add_argument(
        "--encrypted-session-key",
        required=True,
        type=Path,
        help="RSA-encrypted session key file.",
    )
    decrypt_parser.add_argument("--metadata", required=True, type=Path, help="Metadata JSON file.")
    decrypt_parser.add_argument("--private-key", required=True, type=Path, help="Recipient RSA private key PEM.")
    decrypt_parser.add_argument("--output", required=True, type=Path, help="Output decrypted file path.")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "generate-keys":
        generate_rsa_keypair(args.private, args.public, args.size)
        print(f"Private key written to: {args.private}")
        print(f"Public key written to: {args.public}")
    elif args.command == "encrypt":
        encrypt_file(args.input, args.public_key, args.output_prefix)
    elif args.command == "decrypt":
        decrypt_file(
            args.encrypted_file,
            args.encrypted_session_key,
            args.metadata,
            args.private_key,
            args.output,
        )


if __name__ == "__main__":
    main()
