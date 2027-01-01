"""Append-only SHA-256 hash-chained audit trail with tamper verification & safe sandbox demo."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from typing import Any, Optional

from app.db import get_conn
from app.schemas import AuditVerifyResponse, SimulateTamperResponse, UserContext

GENESIS_HASH = "0" * 64


def _compute_hash(
    prev_hash: str,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    event_type: str,
    target_id: Optional[str],
    details_canonical: str,
    created_at: str,
) -> str:
    body = "|".join(
        [
            prev_hash,
            tenant_id,
            actor_id,
            actor_role,
            event_type,
            target_id or "",
            details_canonical,
            created_at,
        ]
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def append_audit(
    db_path: str,
    user: UserContext,
    event_type: str,
    details: dict[str, Any],
    target_id: Optional[str] = None,
) -> str:
    created_at = datetime.now(timezone.utc).isoformat()
    details_canonical = json.dumps(details, sort_keys=True, separators=(",", ":"))
    with get_conn(db_path) as conn:
        last = conn.execute(
            "SELECT entry_hash FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
            (user.tenant_id,),
        ).fetchone()
        prev_hash = last["entry_hash"] if last else GENESIS_HASH
        entry_hash = _compute_hash(
            prev_hash,
            user.tenant_id,
            user.user_id,
            user.role,
            event_type,
            target_id,
            details_canonical,
            created_at,
        )
        conn.execute(
            """
            INSERT INTO audit_log (tenant_id, actor_id, actor_role, event_type, target_id, details_json, prev_hash, entry_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user.tenant_id,
                user.user_id,
                user.role,
                event_type,
                target_id,
                details_canonical,
                prev_hash,
                entry_hash,
                created_at,
            ),
        )
    return entry_hash


def verify_audit_chain(db_path: str, tenant_id: str) -> AuditVerifyResponse:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq ASC",
            (tenant_id,),
        ).fetchall()

    expected_prev = GENESIS_HASH
    for row in rows:
        recomputed = _compute_hash(
            expected_prev,
            row["tenant_id"],
            row["actor_id"],
            row["actor_role"],
            row["event_type"],
            row["target_id"],
            row["details_json"],
            row["created_at"],
        )
        if row["prev_hash"] != expected_prev or row["entry_hash"] != recomputed:
            return AuditVerifyResponse(
                tenant_id=tenant_id,
                total_entries=len(rows),
                chain_valid=False,
                broken_at_seq=row["seq"],
                message=f"Tamper detected at audit sequence #{row['seq']}. Hash chain broken.",
            )
        expected_prev = row["entry_hash"]

    return AuditVerifyResponse(
        tenant_id=tenant_id,
        total_entries=len(rows),
        chain_valid=True,
        broken_at_seq=None,
        message=f"All {len(rows)} audit entries verified intact.",
    )


def simulate_tamper_check(db_path: str, tenant_id: str) -> SimulateTamperResponse:
    """Copies the live DB to a temporary sandbox, alters row #1, and verifies both safely."""
    live = verify_audit_chain(db_path, tenant_id)
    with tempfile.TemporaryDirectory() as tmpdir:
        sandbox_path = os.path.join(tmpdir, "sandbox.db")
        shutil.copy2(db_path, sandbox_path)
        conn = sqlite3.connect(sandbox_path)
        try:
            row = conn.execute(
                "SELECT seq FROM audit_log WHERE tenant_id = ? ORDER BY seq ASC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE audit_log SET actor_id = 'spoofed_insider' WHERE seq = ?",
                    (row[0],),
                )
                conn.commit()
        finally:
            conn.close()
        sandbox = verify_audit_chain(sandbox_path, tenant_id)
    return SimulateTamperResponse(
        live_db=live,
        sandbox_tampered_db=sandbox,
        tampered_field="actor_id -> 'spoofed_insider' on earliest row (sandbox copy only)",
        note="Live database was NOT modified. Tamper was simulated inside a throwaway temp copy.",
    )


def list_audit_entries(db_path: str, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
            (tenant_id, limit),
        ).fetchall()
    return [
        {
            "seq": r["seq"],
            "actor_id": r["actor_id"],
            "actor_role": r["actor_role"],
            "event_type": r["event_type"],
            "target_id": r["target_id"],
            "details": json.loads(r["details_json"]),
            "prev_hash": r["prev_hash"][:12] + "...",
            "entry_hash": r["entry_hash"][:12] + "...",
            "created_at": r["created_at"],
        }
        for r in rows
    ]
