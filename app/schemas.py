from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

Role = Literal["viewer", "support", "ops_lead", "admin"]
Classification = Literal["public", "internal", "confidential", "restricted"]
TicketStatus = Literal["open", "pending_customer", "escalated", "resolved"]
Priority = Literal["low", "medium", "high", "critical"]
ActionType = Literal["update_ticket_status", "issue_refund", "escalate_incident"]


class LoginRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=64)


class SignInRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=2, max_length=80)
    department: str = Field(default="General", min_length=2, max_length=60)
    new_tenant_name: Optional[str] = Field(default=None, max_length=40)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean.split("@")[-1]:
            raise ValueError("Enter a valid email address.")
        return clean


class AdminCreateUserRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=2, max_length=80)
    role: Role = "viewer"
    department: str = Field(default="Support", min_length=2, max_length=60)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if "@" not in clean or "." not in clean.split("@")[-1]:
            raise ValueError("Enter a valid email address.")
        return clean


class UserContext(BaseModel):
    user_id: str
    email: str = ""
    display_name: str
    tenant_id: str
    role: Role
    department: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserContext


class Citation(BaseModel):
    doc_id: str
    chunk_id: Optional[str] = None
    title: str
    department: str
    classification: str
    score: float
    bm25_score: float = 0.0
    vector_score: float = 0.0
    rrf_score: float = 0.0
    snippet: str


class AskRequest(BaseModel):
    query: str = Field(..., min_length=3, max_length=1500)


class ApprovalRecord(BaseModel):
    approval_id: str
    tenant_id: str
    action_type: ActionType
    target_id: str
    payload: dict[str, Any]
    before_state: dict[str, Any]
    reason: str
    risk_level: Literal["medium", "high", "critical"]
    required_approver_role: Role
    requested_by: str
    requester_role: Role
    status: Literal["pending", "approved", "rejected"]
    decided_by: Optional[str] = None
    decision_note: Optional[str] = None
    created_at: str
    decided_at: Optional[str] = None


class AskResponse(BaseModel):
    mode: Literal["read_answer", "awaiting_approval", "denied"]
    answer: str
    provider_used: str
    citations: list[Citation] = Field(default_factory=list)
    filtered_out_count: int = 0
    guardrail_flags: list[str] = Field(default_factory=list)
    pending_approval: Optional[ApprovalRecord] = None
    audit_entry_hash: str


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class TicketPatchProposal(BaseModel):
    ticket_id: str
    new_status: Optional[TicketStatus] = None
    new_priority: Optional[Priority] = None
    refund_amount: Optional[float] = Field(default=None, gt=0, le=5000)

    @field_validator("refund_amount")
    @classmethod
    def round_money(cls, v: Optional[float]) -> Optional[float]:
        return round(v, 2) if v is not None else None


class AuditVerifyResponse(BaseModel):
    tenant_id: str
    total_entries: int
    chain_valid: bool
    broken_at_seq: Optional[int] = None
    message: str


class SimulateTamperResponse(BaseModel):
    live_db: AuditVerifyResponse
    sandbox_tampered_db: AuditVerifyResponse
    tampered_field: str
    note: str


class DocumentTextUploadRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=160)
    department: str = Field(default="Operations", min_length=2, max_length=60)
    classification: Classification = "internal"
    allowed_roles: list[Role] = Field(default_factory=lambda: ["support", "ops_lead", "admin"])
    content: str = Field(..., min_length=20, max_length=200_000)

    @field_validator("allowed_roles")
    @classmethod
    def non_empty_roles(cls, v: list[Role]) -> list[Role]:
        if not v:
            raise ValueError("allowed_roles must contain at least one role")
        return sorted(set(v))


class DocumentUploadResponse(BaseModel):
    doc_id: str
    tenant_id: str
    title: str
    department: str
    classification: Classification
    allowed_roles: list[Role]
    chunk_count: int
    char_count: int
    source_type: str


class RoleDiffEntry(BaseModel):
    user_id: str
    display_name: str
    tenant_id: str
    role: Role
    cited_docs: list[str]
    filtered_out_chunks: int
    top_score: float
    top_snippet: str
