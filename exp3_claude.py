"""
file_encrypt.py — High-performance AES-256-GCM file encryption/decryption.

Encrypted file layout (bytes):
  [0:16]   salt      (PBKDF2 salt, 16 bytes)
  [16:28]  nonce     (GCM nonce, 12 bytes)
  [28:44]  tag       (GCM authentication tag, 16 bytes)
  [44:]    ciphertext

Usage:
  python file_encrypt.py encrypt <input> <output>
  python file_encrypt.py decrypt <input> <output>

Dependencies:
  pip install cryptography
"""

import os
import sys
import getpass
import struct
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag


# ── Constants ────────────────────────────────────────────────────────────────

SALT_SIZE       = 16          # bytes
NONCE_SIZE      = 12          # bytes — 96-bit nonce recommended for GCM
TAG_SIZE        = 16          # bytes — 128-bit GCM authentication tag
HEADER_SIZE     = SALT_SIZE + NONCE_SIZE + TAG_SIZE   # 44 bytes total
KDF_ITERATIONS  = 600_000     # OWASP 2023 minimum recommendation for PBKDF2-SHA256
CHUNK_SIZE      = 64 * 1024   # 64 KiB read chunks during file I/O


# ── Key derivation ────────────────────────────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from *password* and *salt* via PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,              # 256 bits
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode())


# ── Encryption ────────────────────────────────────────────────────────────────

def encrypt_file(src: Path, dst: Path, password: str) -> None:
    """
    Encrypt *src* into *dst* using AES-256-GCM.

    The entire plaintext is read in chunks into memory for encryption.
    AES-GCM requires the full ciphertext + tag before the header can be
    written, so we buffer the ciphertext in memory.  For extremely large
    files (tens of GiB) use a streaming AEAD construction instead.
    """
    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    print(f"[*] Deriving key ({KDF_ITERATIONS:,} PBKDF2 iterations) …", end=" ", flush=True)
    t0  = time.perf_counter()
    key = derive_key(password, salt)
    print(f"done ({time.perf_counter() - t0:.2f}s)")

    aesgcm    = AESGCM(key)
    plaintext = _read_chunks(src)

    print(f"[*] Encrypting {len(plaintext) / 1_048_576:.2f} MiB …", end=" ", flush=True)
    t0         = time.perf_counter()
    # cryptography's AESGCM.encrypt() appends the 16-byte tag at the end
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)
    print(f"done ({time.perf_counter() - t0:.3f}s)")

    ciphertext = ct_and_tag[:-TAG_SIZE]
    tag        = ct_and_tag[-TAG_SIZE:]

    print(f"[*] Writing output …", end=" ", flush=True)
    t0 = time.perf_counter()
    with dst.open("wb") as f:
        f.write(salt)
        f.write(nonce)
        f.write(tag)
        _write_chunks(f, ciphertext)
    print(f"done ({time.perf_counter() - t0:.3f}s)")

    src_mb = src.stat().st_size / 1_048_576
    dst_mb = dst.stat().st_size / 1_048_576
    print(f"[+] Encrypted: {src_mb:.2f} MiB → {dst_mb:.2f} MiB  ({dst})")


# ── Decryption ────────────────────────────────────────────────────────────────

def decrypt_file(src: Path, dst: Path, password: str) -> None:
    """
    Decrypt *src* into *dst*.

    The GCM tag is verified before any plaintext is written; if verification
    fails an InvalidTag exception is raised and no output file is produced.
    """
    file_size = src.stat().st_size
    if file_size < HEADER_SIZE:
        raise ValueError(f"File too small to be a valid encrypted file ({file_size} bytes).")

    with src.open("rb") as f:
        salt  = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        tag   = f.read(TAG_SIZE)
        ciphertext = _read_chunks_fh(f)

    print(f"[*] Deriving key ({KDF_ITERATIONS:,} PBKDF2 iterations) …", end=" ", flush=True)
    t0  = time.perf_counter()
    key = derive_key(password, salt)
    print(f"done ({time.perf_counter() - t0:.2f}s)")

    aesgcm = AESGCM(key)
    # Re-attach tag so the library can verify it
    ct_and_tag = ciphertext + tag

    print(f"[*] Verifying tag & decrypting {len(ciphertext) / 1_048_576:.2f} MiB …",
          end=" ", flush=True)
    t0 = time.perf_counter()
    try:
        plaintext = aesgcm.decrypt(nonce, ct_and_tag, None)
    except InvalidTag:
        print()
        raise InvalidTag(
            "Authentication failed — wrong password or the file has been tampered with."
        )
    print(f"done ({time.perf_counter() - t0:.3f}s)")

    print(f"[*] Writing output …", end=" ", flush=True)
    t0 = time.perf_counter()
    with dst.open("wb") as f:
        _write_chunks(f, plaintext)
    print(f"done ({time.perf_counter() - t0:.3f}s)")

    dst_mb = dst.stat().st_size / 1_048_576
    print(f"[+] Decrypted: {dst_mb:.2f} MiB  ({dst})")


# ── I/O helpers ───────────────────────────────────────────────────────────────

def _read_chunks(path: Path) -> bytes:
    """Read an entire file in CHUNK_SIZE slices and return the concatenated bytes."""
    buf = bytearray()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            buf += chunk
    return bytes(buf)


def _read_chunks_fh(fh) -> bytes:
    """Same as _read_chunks but operates on an already-open file handle."""
    buf = bytearray()
    for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
        buf += chunk
    return bytes(buf)


def _write_chunks(fh, data: bytes) -> None:
    """Write *data* to *fh* in CHUNK_SIZE slices."""
    mv = memoryview(data)
    offset = 0
    while offset < len(mv):
        fh.write(mv[offset:offset + CHUNK_SIZE])
        offset += CHUNK_SIZE


# ── CLI ───────────────────────────────────────────────────────────────────────

def _prompt_password(confirm: bool) -> str:
    pw = getpass.getpass("Password: ")
    if not pw:
        print("Error: password must not be empty.", file=sys.stderr)
        sys.exit(1)
    if confirm:
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("Error: passwords do not match.", file=sys.stderr)
            sys.exit(1)
    return pw


def main() -> None:
    if len(sys.argv) != 4 or sys.argv[1] not in ("encrypt", "decrypt"):
        print(__doc__)
        sys.exit(1)

    mode, src_arg, dst_arg = sys.argv[1], sys.argv[2], sys.argv[3]
    src = Path(src_arg)
    dst = Path(dst_arg)

    if not src.exists():
        print(f"Error: source file not found: {src}", file=sys.stderr)
        sys.exit(1)

    if dst.exists():
        answer = input(f"Output file '{dst}' already exists. Overwrite? [y/N] ")
        if answer.strip().lower() != "y":
            print("Aborted.")
            sys.exit(0)

    password = _prompt_password(confirm=(mode == "encrypt"))

    try:
        if mode == "encrypt":
            encrypt_file(src, dst, password)
        else:
            decrypt_file(src, dst, password)
    except InvalidTag as exc:
        print(f"\n[!] {exc}", file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        print(f"\n[!] Unexpected error: {exc}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()