"""Human-in-the-Loop approval queue with separation-of-duties & replay protection."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import HTTPException, status

from app.audit import append_audit
from app.config import APPROVER_ROLES, HIGH_VALUE_REFUND_LIMIT, ROLE_HIERARCHY
from app.db import get_conn
from app.schemas import ActionType, ApprovalRecord, Role, UserContext


def _row_to_record(r: Any) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=r["approval_id"],
        tenant_id=r["tenant_id"],
        action_type=r["action_type"],
        target_id=r["target_id"],
        payload=json.loads(r["payload_json"]),
        before_state=json.loads(r["before_json"]),
        reason=r["reason"],
        risk_level=r["risk_level"],
        required_approver_role=r["required_approver_role"],
        requested_by=r["requested_by"],
        requester_role=r["requester_role"],
        status=r["status"],
        decided_by=r["decided_by"],
        decision_note=r["decision_note"],
        created_at=r["created_at"],
        decided_at=r["decided_at"],
    )


def _assess_risk(action_type: ActionType, payload: dict[str, Any]) -> tuple[Literal["medium", "high", "critical"], Role]:
    if action_type == "issue_refund":
        amount = float(payload.get("refund_amount", 0))
        if amount > HIGH_VALUE_REFUND_LIMIT:
            return "critical", "admin"
        return "high", "ops_lead"
    if action_type == "escalate_incident":
        return "high", "ops_lead"
    return "medium", "ops_lead"


def create_pending_approval(
    db_path: str,
    user: UserContext,
    action_type: ActionType,
    ticket_id: str,
    payload: dict[str, Any],
    reason: str,
) -> tuple[ApprovalRecord, str]:
    with get_conn(db_path) as conn:
        ticket = conn.execute(
            "SELECT * FROM tickets WHERE ticket_id = ? AND tenant_id = ?",
            (ticket_id, user.tenant_id),
        ).fetchone()
        if not ticket:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Ticket {ticket_id} not found in tenant {user.tenant_id}.",
            )
        before_state = {
            "status": ticket["status"],
            "priority": ticket["priority"],
            "refund_amount": ticket["refund_amount"],
        }
        risk_level, required_role = _assess_risk(action_type, payload)
        approval_id = f"APR-{uuid.uuid4().hex[:8].upper()}"
        created_at = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO approvals (
                approval_id, tenant_id, action_type, target_id, payload_json, before_json,
                reason, risk_level, required_approver_role, requested_by, requester_role,
                status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                approval_id,
                user.tenant_id,
                action_type,
                ticket_id,
                json.dumps(payload),
                json.dumps(before_state),
                reason,
                risk_level,
                required_role,
                user.user_id,
                user.role,
                created_at,
            ),
        )
        row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()

    record = _row_to_record(row)
    audit_hash = append_audit(
        db_path,
        user,
        event_type="approval_requested",
        target_id=approval_id,
        details={
            "action_type": action_type,
            "ticket_id": ticket_id,
            "payload": payload,
            "risk_level": risk_level,
            "required_approver_role": required_role,
        },
    )
    return record, audit_hash


def list_approvals(db_path: str, tenant_id: str, status_filter: str | None = None) -> list[ApprovalRecord]:
    with get_conn(db_path) as conn:
        if status_filter:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
                (tenant_id, status_filter),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
    return [_row_to_record(r) for r in rows]


def decide_approval(
    db_path: str,
    approver: UserContext,
    approval_id: str,
    decision: Literal["approve", "reject"],
    note: str = "",
) -> ApprovalRecord:
    if approver.role not in APPROVER_ROLES:
        append_audit(
            db_path,
            approver,
            event_type="approval_denied_unauthorized",
            target_id=approval_id,
            details={"reason": "role lacks approval permission"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only ops_lead or admin can approve or reject actions.",
        )

    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM approvals WHERE approval_id = ? AND tenant_id = ?",
            (approval_id, approver.tenant_id),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Approval {approval_id} not found in tenant {approver.tenant_id}.",
            )
        if row["status"] != "pending":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval {approval_id} is already '{row['status']}' (replay blocked).",
            )
        # Separation of duties: requester cannot approve their own write action
        if decision == "approve" and row["requested_by"] == approver.user_id:
            append_audit(
                db_path,
                approver,
                event_type="approval_self_approve_blocked",
                target_id=approval_id,
                details={"action_type": row["action_type"], "target_id": row["target_id"]},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Separation of duties violation: you cannot approve your own request.",
            )
        # Enforce risk-tiered approver privilege (e.g., refund > $250 requires admin)
        if decision == "approve" and ROLE_HIERARCHY[approver.role] < ROLE_HIERARCHY[row["required_approver_role"]]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This {row['risk_level']}-risk action requires '{row['required_approver_role']}' approval.",
            )

        decided_at = datetime.now(timezone.utc).isoformat()
        new_status = "approved" if decision == "approve" else "rejected"
        payload = json.loads(row["payload_json"])

        if decision == "approve":
            _execute_write_action(conn, approver.tenant_id, row["action_type"], row["target_id"], payload)

        conn.execute(
            """
            UPDATE approvals
            SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
            WHERE approval_id = ?
            """,
            (new_status, approver.user_id, note, decided_at, approval_id),
        )
        updated = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()

    append_audit(
        db_path,
        approver,
        event_type=f"approval_{new_status}",
        target_id=approval_id,
        details={
            "action_type": row["action_type"],
            "ticket_id": row["target_id"],
            "payload": payload,
            "note": note,
        },
    )
    return _row_to_record(updated)


def _execute_write_action(conn: Any, tenant_id: str, action_type: str, ticket_id: str, payload: dict[str, Any]) -> None:
    if action_type == "issue_refund":
        amount = float(payload["refund_amount"])
        conn.execute(
            """
            UPDATE tickets
            SET refund_amount = ROUND(refund_amount + ?, 2),
                status = 'resolved',
                updated_at = datetime('now')
            WHERE ticket_id = ? AND tenant_id = ?
            """,
            (amount, ticket_id, tenant_id),
        )
    elif action_type == "escalate_incident":
        conn.execute(
            """
            UPDATE tickets
            SET status = 'escalated',
                priority = 'critical',
                updated_at = datetime('now')
            WHERE ticket_id = ? AND tenant_id = ?
            """,
            (ticket_id, tenant_id),
        )
    elif action_type == "update_ticket_status":
        conn.execute(
            """
            UPDATE tickets
            SET status = COALESCE(?, status),
                priority = COALESCE(?, priority),
                updated_at = datetime('now')
            WHERE ticket_id = ? AND tenant_id = ?
            """,
            (payload.get("new_status"), payload.get("new_priority"), ticket_id, tenant_id),
        )
