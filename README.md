# PGP Hybrid Encryption Simulator

This project simulates the core PGP encryption workflow using hybrid encryption:

- File data is encrypted with a random AES-256 session key.
- The session key is encrypted with the recipient's RSA public key.
- The recipient decrypts the session key with their RSA private key, then decrypts the file.

## Requirements

- Python 3.8+
- `cryptography` package

Install dependency:

```bash
python -m pip install -r requirements.txt
```

## Usage

## Quick test (Windows / PowerShell)

Run these commands from the project folder:

```powershell
python -m pip install -r requirements.txt
python pgp_simulator.py generate-keys --private private_key.pem --public public_key.pem
python pgp_simulator.py encrypt --input sample_input.txt --public-key public_key.pem --output-prefix encrypted_message
python pgp_simulator.py decrypt --encrypted-file encrypted_message.bin --encrypted-session-key encrypted_message_session_key.bin --metadata encrypted_message_metadata.json --private-key private_key.pem --output decrypted_output.txt
fc.exe sample_input.txt decrypted_output.txt
```

If `fc.exe` prints no differences, encryption/decryption worked correctly.

## One-command test

If you just want to verify the project quickly, run:

```powershell
python test_pgp.py
```

This single command runs key generation, encryption, decryption, and integrity check automatically.

Generate RSA key pair:

```bash
python pgp_simulator.py generate-keys --private private_key.pem --public public_key.pem
```

Encrypt a file:

```bash
python pgp_simulator.py encrypt --input sample_input.txt --public-key public_key.pem --output-prefix encrypted_message
```

This creates:

- `encrypted_message.bin` (AES-GCM encrypted file data)
- `encrypted_message_session_key.bin` (RSA encrypted session key)
- `encrypted_message_metadata.json` (nonce + algorithm details)

Decrypt the file:

```bash
python pgp_simulator.py decrypt --encrypted-file encrypted_message.bin --encrypted-session-key encrypted_message_session_key.bin --metadata encrypted_message_metadata.json --private-key private_key.pem --output decrypted_message.txt
```
