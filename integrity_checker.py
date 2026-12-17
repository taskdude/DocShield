"""
integrity_checker.py
Handles SHA-256 file hashing and HMAC-SHA256 record authentication.
Keeps the HMAC secret key outside public source code in a local key file
(or environment variable DOCSHIELD_HMAC_KEY).
"""

import hashlib
import hmac
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_KEY_FILE = BASE_DIR / "data" / ".hmac_secret.key"


def get_or_create_hmac_key(key_path: Path = DEFAULT_KEY_FILE) -> bytes:
    env_key = os.environ.get("DOCSHIELD_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists() and key_path.stat().st_size > 0:
        return key_path.read_bytes().strip()

    generated_key = os.urandom(32).hex().encode("utf-8")
    key_path.write_bytes(generated_key)
    return generated_key


def compute_sha256_file(file_path: str | Path, chunk_size: int = 65536) -> str:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found for hashing: {path}")

    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Expected bytes-like object for SHA-256 calculation.")
    return hashlib.sha256(data).hexdigest()


def generate_record_hmac(
    doc_id: str,
    original_filename: str,
    sha256_hash: str,
    registered_at: str,
    secret_key: bytes | None = None,
) -> str:
    key = secret_key if secret_key is not None else get_or_create_hmac_key()
    payload = f"{doc_id}|{original_filename}|{sha256_hash}|{registered_at}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_record_hmac(
    doc_id: str,
    original_filename: str,
    sha256_hash: str,
    registered_at: str,
    stored_hmac: str,
    secret_key: bytes | None = None,
) -> bool:
    if not stored_hmac:
        return False
    expected_hmac = generate_record_hmac(
        doc_id=doc_id,
        original_filename=original_filename,
        sha256_hash=sha256_hash,
        registered_at=registered_at,
        secret_key=secret_key,
    )
    return hmac.compare_digest(expected_hmac, stored_hmac)
