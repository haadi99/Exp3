import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# Configuration
SALT_SIZE = 16          # bytes
NONCE_SIZE = 12         # bytes (recommended for GCM)
KEY_SIZE = 32           # 32 bytes = AES-256
TAG_SIZE = 16           # bytes
PBKDF2_ITERATIONS = 600_000
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit AES key from a password using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """
    Encrypt a file using AES-256-GCM.

    Output format:
    [16-byte salt][12-byte nonce][ciphertext][16-byte GCM tag]
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password, salt)

    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce)
    ).encryptor()

    with open(input_path, "rb") as infile, open(output_path, "wb") as outfile:
        # Write header
        outfile.write(salt)
        outfile.write(nonce)

        # Stream encryption
        while True:
            chunk = infile.read(CHUNK_SIZE)
            if not chunk:
                break

            ciphertext = encryptor.update(chunk)
            outfile.write(ciphertext)

        encryptor.finalize()

        # Append authentication tag
        outfile.write(encryptor.tag)


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """
    Decrypt a file encrypted by encrypt_file().

    Verifies the GCM authentication tag before successful completion.
    Raises an exception if authentication fails.
    """
    file_size = os.path.getsize(input_path)

    if file_size < SALT_SIZE + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Invalid encrypted file.")

    with open(input_path, "rb") as infile:
        # Read metadata
        salt = infile.read(SALT_SIZE)
        nonce = infile.read(NONCE_SIZE)

        # Tag is stored at the end of the file
        ciphertext_length = file_size - SALT_SIZE - NONCE_SIZE - TAG_SIZE

        # Seek to tag and read it
        infile.seek(SALT_SIZE + NONCE_SIZE + ciphertext_length)
        tag = infile.read(TAG_SIZE)

        # Return to ciphertext start
        infile.seek(SALT_SIZE + NONCE_SIZE)

        key = derive_key(password, salt)

        decryptor = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag)
        ).decryptor()

        with open(output_path, "wb") as outfile:
            remaining = ciphertext_length

            while remaining > 0:
                read_size = min(CHUNK_SIZE, remaining)
                chunk = infile.read(read_size)

                plaintext = decryptor.update(chunk)
                outfile.write(plaintext)

                remaining -= len(chunk)

            # Authentication tag verification occurs here
            decryptor.finalize()


if __name__ == "__main__":
    password = "StrongPassword123!"

    # Encrypt
    encrypt_file(
        "large_input_file.bin",
        "large_input_file.bin.enc",
        password
    )

    # Decrypt
    try:
        decrypt_file(
            "large_input_file.bin.enc",
            "recovered_file.bin",
            password
        )
        print("Decryption successful.")
    except Exception as e:
        print("Decryption failed:", e)