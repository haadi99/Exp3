import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

# Chunk size for memory efficiency (64 KB)
CHUNK_SIZE = 64 * 1024  

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 32-byte (256-bit) key from the password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_file(input_path: str, output_path: str, password: str):
    """Encrypts a file using AES-256-GCM."""
    # Generate random salt (16 bytes) and nonce (12 bytes)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)

    # Initialize the encryptor
    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce)
    ).encryptor()

    with open(input_path, 'rb') as f_in, open(output_path, 'wb') as f_out:
        # Write salt and nonce at the beginning of the file
        f_out.write(salt)
        f_out.write(nonce)

        # Read and encrypt the file in chunks
        while chunk := f_in.read(CHUNK_SIZE):
            f_out.write(encryptor.update(chunk))

        encryptor.finalize()
        
        # Write the GCM tag (16 bytes) at the end
        f_out.write(encryptor.tag)

def decrypt_file(input_path: str, output_path: str, password: str):
    """Decrypts an encrypted file and verifies the authentication tag."""
    file_size = os.path.getsize(input_path)
    
    # File size must be larger than the minimum metadata (Salt + Nonce + Tag)
    if file_size < 16 + 12 + 16:
        raise ValueError("Invalid file: File is too small to contain valid encrypted data.")

    with open(input_path, 'rb') as f_in:
        # Read salt and nonce from the beginning
        salt = f_in.read(16)
        nonce = f_in.read(12)

        # Seek to the end to read the GCM tag
        f_in.seek(-16, os.SEEK_END)
        tag = f_in.read(16)

        # Reset cursor to the start of the ciphertext (28th byte)
        f_in.seek(28)

        key = derive_key(password, salt)
        
        # Initialize the decryptor with the tag
        decryptor = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag)
        ).decryptor()

        with open(output_path, 'wb') as f_out:
            bytes_left = file_size - 16 - 12 - 16  # Size of the ciphertext only
            
            while bytes_left > 0:
                read_size = min(CHUNK_SIZE, bytes_left)
                chunk = f_in.read(read_size)
                bytes_left -= len(chunk)
                f_out.write(decryptor.update(chunk))

            try:
                # Final verification (checks the GCM tag)
                decryptor.finalize()
            except InvalidTag:
                # If authentication fails, delete the partially created output file
                f_out.close()
                os.remove(output_path)
                raise ValueError("Authentication failed! Incorrect password or corrupted file.")

# --- Usage Example ---
if __name__ == "__main__":
    pwd = "super_secure_password_123"
    
    # Encryption
    # encrypt_file("large_document.pdf", "large_document.enc", pwd)
    # print("Encryption successful!")

    # Decryption
    # decrypt_file("large_document.enc", "restored_document.pdf", pwd)
    # print("Decryption successful!")