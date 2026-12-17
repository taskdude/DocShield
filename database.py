"""
database.py
Manages SQLite database initialization, file registry records,
HMAC record verification, and verification attempt logs.
Original registration records are never overwritten during verification.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import uuid

from integrity_checker import (
    generate_record_hmac,
    get_or_create_hmac_key,
    verify_record_hmac,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "docshield.db"


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                doc_id TEXT PRIMARY KEY,
                display_name TEXT UNIQUE NOT NULL,
                original_filename TEXT NOT NULL,
                file_type TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                hmac_signature TEXT NOT NULL,
                snapshot_path TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                registered_at TEXT NOT NULL,
                last_status TEXT DEFAULT 'REGISTERED (BASELINE)',
                last_checked_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS verification_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                computed_sha256 TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                verified_at TEXT NOT NULL,
                FOREIGN KEY (doc_id) REFERENCES documents(doc_id)
            )
            """
        )
        conn.commit()


def get_all_registered_names(db_path: Path = DB_PATH) -> set[str]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT display_name FROM documents").fetchall()
        return {row["display_name"] for row in rows}


def register_document(
    display_name: str,
    original_filename: str,
    file_type: str,
    sha256_hash: str,
    snapshot_path: str,
    file_size_bytes: int,
    db_path: Path = DB_PATH,
) -> dict:
    init_db(db_path)
    doc_id = f"DOC-{uuid.uuid4().hex[:10].upper()}"
    registered_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    key = get_or_create_hmac_key()
    hmac_sig = generate_record_hmac(
        doc_id=doc_id,
        original_filename=display_name,
        sha256_hash=sha256_hash,
        registered_at=registered_at,
        secret_key=key,
    )

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO documents (
                doc_id, display_name, original_filename, file_type,
                sha256_hash, hmac_signature, snapshot_path, file_size_bytes,
                registered_at, last_status, last_checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                display_name,
                original_filename,
                file_type,
                sha256_hash,
                hmac_sig,
                str(snapshot_path),
                file_size_bytes,
                registered_at,
                "BASELINE REGISTERED",
                None,
            ),
        )
        conn.commit()

    return get_document_by_id(doc_id, db_path=db_path)


def get_document_by_id(doc_id: str, db_path: Path = DB_PATH) -> dict | None:
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
        if not row:
            return None
        record = dict(row)
        record["hmac_valid"] = verify_record_hmac(
            doc_id=record["doc_id"],
            original_filename=record["display_name"],
            sha256_hash=record["sha256_hash"],
            registered_at=record["registered_at"],
            stored_hmac=record["hmac_signature"],
        )
        return record


def list_registered_documents(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM documents ORDER BY registered_at DESC, rowid DESC"
        ).fetchall()
        results = []
        for row in rows:
            rec = dict(row)
            rec["hmac_valid"] = verify_record_hmac(
                doc_id=rec["doc_id"],
                original_filename=rec["display_name"],
                sha256_hash=rec["sha256_hash"],
                registered_at=rec["registered_at"],
                stored_hmac=rec["hmac_signature"],
            )
            results.append(rec)
        return results


def record_verification_attempt(
    doc_id: str,
    display_name: str,
    computed_sha256: str,
    expected_sha256: str,
    status: str,
    summary: str,
    db_path: Path = DB_PATH,
) -> None:
    init_db(db_path)
    verified_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO verification_logs (
                doc_id, display_name, computed_sha256, expected_sha256,
                status, summary, verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                display_name,
                computed_sha256,
                expected_sha256,
                status,
                summary,
                verified_at,
            ),
        )
        conn.execute(
            """
            UPDATE documents
            SET last_status = ?, last_checked_at = ?
            WHERE doc_id = ?
            """,
            (status, verified_at, doc_id),
        )
        conn.commit()


def list_verification_logs(db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM verification_logs ORDER BY verified_at DESC, log_id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_metrics(db_path: Path = DB_PATH) -> dict:
    init_db(db_path)
    with get_connection(db_path) as conn:
        total_docs = conn.execute("SELECT COUNT(*) AS cnt FROM documents").fetchone()["cnt"]
        total_attempts = conn.execute("SELECT COUNT(*) AS cnt FROM verification_logs").fetchone()["cnt"]
        verified_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM verification_logs WHERE status = 'VERIFIED'"
        ).fetchone()["cnt"]
        tampered_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM verification_logs WHERE status = 'TAMPERING DETECTED'"
        ).fetchone()["cnt"]

    return {
        "total_registered": total_docs,
        "total_verification_attempts": total_attempts,
        "verified_attempts": verified_count,
        "tampered_attempts": tampered_count,
    }
