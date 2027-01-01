"""Database layer (zero-setup SQLite mirroring sql/001_postgres_rls.sql policies)."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator

from app.seed_data import SEED_DOCUMENTS, SEED_TICKETS

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id         TEXT PRIMARY KEY,
    email           TEXT UNIQUE NOT NULL,
    display_name    TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    role            TEXT NOT NULL,
    department      TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS documents (
    doc_id          TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    title           TEXT NOT NULL,
    department      TEXT NOT NULL,
    classification  TEXT NOT NULL,
    allowed_roles   TEXT NOT NULL,
    content         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS doc_chunks (
    chunk_id        TEXT PRIMARY KEY,
    doc_id          TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    chunk_index     INTEGER NOT NULL,
    title           TEXT NOT NULL,
    department      TEXT NOT NULL,
    classification  TEXT NOT NULL,
    allowed_roles   TEXT NOT NULL,
    content         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant ON doc_chunks(tenant_id, doc_id);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id       TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    subject         TEXT NOT NULL,
    customer_name   TEXT NOT NULL,
    status          TEXT NOT NULL,
    priority        TEXT NOT NULL,
    refund_amount   REAL NOT NULL DEFAULT 0.0,
    owner_team      TEXT NOT NULL,
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id            TEXT PRIMARY KEY,
    tenant_id              TEXT NOT NULL,
    action_type            TEXT NOT NULL,
    target_id              TEXT NOT NULL,
    payload_json           TEXT NOT NULL,
    before_json            TEXT NOT NULL,
    reason                 TEXT NOT NULL,
    risk_level             TEXT NOT NULL,
    required_approver_role TEXT NOT NULL,
    requested_by           TEXT NOT NULL,
    requester_role         TEXT NOT NULL,
    status                 TEXT NOT NULL,
    decided_by             TEXT,
    decision_note          TEXT,
    created_at             TEXT NOT NULL,
    decided_at             TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id       TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    actor_role      TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    target_id       TEXT,
    details_json    TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""


def _backfill_chunks(conn: sqlite3.Connection) -> None:
    """Ensures every document has rows in doc_chunks (migrates older DBs seamlessly)."""
    from app.ingest import chunk_text

    docs = conn.execute(
        "SELECT doc_id, tenant_id, title, department, classification, allowed_roles, content FROM documents"
    ).fetchall()
    existing_doc_ids = {
        r[0] for r in conn.execute("SELECT DISTINCT doc_id FROM doc_chunks").fetchall()
    }
    rows_to_insert = []
    for d in docs:
        doc_id, tenant_id, title, dept, cls, roles_json, content = d
        if doc_id in existing_doc_ids:
            continue
        for idx, ch in enumerate(chunk_text(content), start=1):
            rows_to_insert.append(
                (f"{doc_id}#C{idx}", doc_id, tenant_id, idx, title, dept, cls, roles_json, ch)
            )
    if rows_to_insert:
        conn.executemany(
            """
            INSERT OR REPLACE INTO doc_chunks
                (chunk_id, doc_id, tenant_id, chunk_index, title, department, classification, allowed_roles, content)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows_to_insert,
        )


def init_db(db_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        existing_docs = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        if existing_docs == 0:
            conn.executemany(
                """
                INSERT INTO documents (doc_id, tenant_id, title, department, classification, allowed_roles, content)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        d["doc_id"],
                        d["tenant_id"],
                        d["title"],
                        d["department"],
                        d["classification"],
                        json.dumps(d["allowed_roles"]),
                        d["content"],
                    )
                    for d in SEED_DOCUMENTS
                ],
            )
        _backfill_chunks(conn)
        # Seed demo users with scrypt-hashed password (idempotent — preserves custom accounts!)
        from app.auth import DEMO_DEFAULT_PASSWORD, DEMO_USERS, hash_password

        existing_uids = {r[0] for r in conn.execute("SELECT user_id FROM users").fetchall()}
        for u in DEMO_USERS.values():
            if u.user_id in existing_uids:
                continue
            conn.execute(
                """
                INSERT OR IGNORE INTO users (user_id, email, display_name, tenant_id, role, department, password_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u.user_id,
                    u.email,
                    u.display_name,
                    u.tenant_id,
                    u.role,
                    u.department,
                    hash_password(DEMO_DEFAULT_PASSWORD),
                ),
            )
        existing_tickets = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        if existing_tickets == 0:
            conn.executemany(
                """
                INSERT INTO tickets (ticket_id, tenant_id, subject, customer_name, status, priority, refund_amount, owner_team)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        t["ticket_id"],
                        t["tenant_id"],
                        t["subject"],
                        t["customer_name"],
                        t["status"],
                        t["priority"],
                        t["refund_amount"],
                        t["owner_team"],
                    )
                    for t in SEED_TICKETS
                ],
            )
        conn.commit()


@contextmanager
def get_conn(db_path: str) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
