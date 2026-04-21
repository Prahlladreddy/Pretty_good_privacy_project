from pathlib import Path

from pgp_simulator import decrypt_file, encrypt_file, generate_rsa_keypair


def run_test() -> None:
    base = Path(".")
    sample_input = base / "sample_input.txt"
    private_key = base / "private_key.pem"
    public_key = base / "public_key.pem"
    output_prefix = "encrypted_message"
    encrypted_file = base / "encrypted_message.bin"
    encrypted_session_key = base / "encrypted_message_session_key.bin"
    metadata_file = base / "encrypted_message_metadata.json"
    decrypted_output = base / "decrypted_output.txt"

    if not sample_input.exists():
        sample_input.write_text(
            "Hello from PGP simulator.\n"
            "This is a sample plaintext file.\n"
            "After decryption, this content should match exactly.\n",
            encoding="utf-8",
        )

    generate_rsa_keypair(private_key, public_key)
    encrypt_file(sample_input, public_key, output_prefix)
    decrypt_file(encrypted_file, encrypted_session_key, metadata_file, private_key, decrypted_output)

    original = sample_input.read_bytes()
    recovered = decrypted_output.read_bytes()
    if original != recovered:
        raise SystemExit("Test failed: decrypted output does not match original input.")

    print("Test passed: decrypted output matches original input.")


if __name__ == "__main__":
    run_test()
