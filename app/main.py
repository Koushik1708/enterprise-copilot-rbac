"""FastAPI entrypoint for the Permission-Aware Enterprise Copilot + Approval Gate."""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile, status

from app.agent import handle_copilot_query
from app.approvals import decide_approval, list_approvals
from app.audit import append_audit, list_audit_entries, simulate_tamper_check, verify_audit_chain
from app.auth import (
    DEMO_USERS,
    admin_create_user,
    authenticate_email_password,
    get_current_user,
    issue_token,
    list_all_users,
    register_user,
)
from app.config import settings
from app.db import get_conn, init_db
from app.ingest import delete_document, extract_text_from_bytes, ingest_document
from app.retriever import retrieve_authorized_chunks
from app.schemas import (
    AdminCreateUserRequest,
    ApprovalDecisionRequest,
    ApprovalRecord,
    AskRequest,
    AskResponse,
    AuditVerifyResponse,
    Classification,
    DocumentTextUploadRequest,
    DocumentUploadResponse,
    LoginRequest,
    RegisterRequest,
    Role,
    RoleDiffEntry,
    SignInRequest,
    SimulateTamperResponse,
    TokenResponse,
    UserContext,
)


def create_app(db_path: str | None = None) -> FastAPI:
    active_db = db_path or settings.db_path

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db(active_db)
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Forward Deployed Engineer reference implementation: permission-first hybrid RAG "
            "(BM25 + TF-IDF vector RRF), tenant isolation, real scrypt signup/signin, "
            "human-in-the-loop write approvals, PDF/MD ingestion, PII redaction, "
            "optional Ollama/OpenAI/Gemini synthesis, and SHA-256 hash-chained audit logging."
        ),
        lifespan=lifespan,
    )
    app.state.db_path = active_db

    @app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "version": settings.app_version,
            "provider": settings.llm_provider,
            "ollama_model": settings.ollama_model if settings.llm_provider == "ollama" else "",
        }

    @app.get("/auth/demo-users", response_model=list[UserContext])
    def demo_users() -> list[UserContext]:
        return list(DEMO_USERS.values())

    @app.get("/auth/users", response_model=list[UserContext])
    def tenant_users(user: UserContext = Depends(get_current_user)) -> list[UserContext]:
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only tenant admins can list workspace users.",
            )
        return [u for u in list_all_users(app.state.db_path) if u.tenant_id == user.tenant_id]

    @app.post("/auth/login", response_model=TokenResponse)
    def login(body: LoginRequest) -> TokenResponse:
        """One-click demo login (kept for fast recruiter/reviewer testing)."""
        user = DEMO_USERS.get(body.user_id)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown user_id '{body.user_id}'. Call GET /auth/demo-users or use POST /auth/signin.",
            )
        return TokenResponse(
            access_token=issue_token(user),
            expires_in=settings.token_ttl_seconds,
            user=user,
        )

    @app.post("/auth/signin", response_model=TokenResponse)
    def signin(body: SignInRequest) -> TokenResponse:
        """Real email + password sign-in verified via scrypt + constant-time comparison."""
        user = authenticate_email_password(app.state.db_path, body.email, body.password)
        append_audit(app.state.db_path, user, "user_signin", {"email": user.email})
        return TokenResponse(
            access_token=issue_token(user),
            expires_in=settings.token_ttl_seconds,
            user=user,
        )

    @app.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
    def register(body: RegisterRequest) -> TokenResponse:
        """
        Real self-signup:
        - Default workspace (`tenant_acme`) assigns least-privilege `viewer`.
        - Entering a new workspace name creates an isolated tenant where the founder is `admin`.
        """
        user = register_user(
            db_path=app.state.db_path,
            email=body.email,
            password=body.password,
            display_name=body.display_name,
            department=body.department,
            new_tenant_name=body.new_tenant_name,
        )
        append_audit(
            app.state.db_path,
            user,
            "user_registered",
            {"email": user.email, "role": user.role, "tenant_id": user.tenant_id},
            target_id=user.user_id,
        )
        return TokenResponse(
            access_token=issue_token(user),
            expires_in=settings.token_ttl_seconds,
            user=user,
        )

    @app.post("/auth/admin/create-user", response_model=UserContext, status_code=status.HTTP_201_CREATED)
    def create_user_by_admin(
        body: AdminCreateUserRequest,
        user: UserContext = Depends(get_current_user),
    ) -> UserContext:
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only tenant admins can provision users.",
            )
        new_user = admin_create_user(
            db_path=app.state.db_path,
            admin=user,
            email=body.email,
            password=body.password,
            display_name=body.display_name,
            role=body.role,
            department=body.department,
        )
        append_audit(
            app.state.db_path,
            user,
            "user_provisioned",
            {"email": new_user.email, "role": new_user.role},
            target_id=new_user.user_id,
        )
        return new_user

    @app.get("/documents")
    def visible_documents(user: UserContext = Depends(get_current_user)) -> list[dict[str, Any]]:
        """Shows ONLY documents the current user's tenant & role are permitted to read."""
        with get_conn(app.state.db_path) as conn:
            rows = conn.execute(
                "SELECT d.doc_id, d.title, d.department, d.classification, d.allowed_roles, "
                "(SELECT COUNT(*) FROM doc_chunks c WHERE c.doc_id = d.doc_id) AS chunk_count "
                "FROM documents d WHERE d.tenant_id = ? ORDER BY d.doc_id ASC",
                (user.tenant_id,),
            ).fetchall()
        return [
            {
                "doc_id": r["doc_id"],
                "title": r["title"],
                "department": r["department"],
                "classification": r["classification"],
                "allowed_roles": json.loads(r["allowed_roles"]),
                "chunk_count": r["chunk_count"],
            }
            for r in rows
            if user.role in json.loads(r["allowed_roles"])
        ]

    @app.post("/documents/text", response_model=DocumentUploadResponse, status_code=status.HTTP_201_CREATED)
    def upload_text_document(
        body: DocumentTextUploadRequest,
        user: UserContext = Depends(get_current_user),
    ) -> DocumentUploadResponse:
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only tenant admins can ingest documents.",
            )
        try:
            return ingest_document(
                db_path=app.state.db_path,
                user=user,
                title=body.title,
                department=body.department,
                classification=body.classification,
                allowed_roles=body.allowed_roles,
                content=body.content,
                source_type="text",
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    @app.post("/documents/upload", response_model=DocumentUploadResponse, status_code=status.HTTP_201_CREATED)
    async def upload_file_document(
        file: UploadFile = File(...),
        title: str = Form(..., min_length=3, max_length=160),
        department: str = Form("Operations"),
        classification: Classification = Form("internal"),
        allowed_roles: str = Form("support,ops_lead,admin"),
        user: UserContext = Depends(get_current_user),
    ) -> DocumentUploadResponse:
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only tenant admins can upload documents.",
            )
        raw = await file.read()
        valid_roles: set[str] = {"viewer", "support", "ops_lead", "admin"}
        parsed_roles: list[Role] = [
            r.strip() for r in allowed_roles.split(",") if r.strip() in valid_roles
        ]  # type: ignore[assignment]
        if not parsed_roles:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide at least one valid role: viewer, support, ops_lead, admin.",
            )
        try:
            text, source_type = extract_text_from_bytes(file.filename or "doc.txt", raw)
            return ingest_document(
                db_path=app.state.db_path,
                user=user,
                title=title,
                department=department,
                classification=classification,
                allowed_roles=parsed_roles,
                content=text,
                source_type=source_type,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    @app.delete("/documents/{doc_id}")
    def remove_document(doc_id: str, user: UserContext = Depends(get_current_user)) -> dict[str, Any]:
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only tenant admins can delete documents.",
            )
        if not delete_document(app.state.db_path, user, doc_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Document {doc_id} not found.")
        return {"deleted": True, "doc_id": doc_id}

    @app.post("/documents/role-diff", response_model=list[RoleDiffEntry])
    def role_diff(body: AskRequest, user: UserContext = Depends(get_current_user)) -> list[RoleDiffEntry]:
        """Demo endpoint: compares what each persona retrieves for the same query."""
        if user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Role Diff comparison requires admin privilege (prevents leaking existence of restricted docs).",
            )
        results: list[RoleDiffEntry] = []
        for u in DEMO_USERS.values():
            cits, blocked = retrieve_authorized_chunks(app.state.db_path, u, body.query, top_k=3)
            results.append(
                RoleDiffEntry(
                    user_id=u.user_id,
                    display_name=u.display_name,
                    tenant_id=u.tenant_id,
                    role=u.role,
                    cited_docs=[f"{c.doc_id} ({c.chunk_id})" for c in cits],
                    filtered_out_chunks=blocked,
                    top_score=cits[0].score if cits else 0.0,
                    top_snippet=cits[0].snippet[:180] if cits else "— Blocked / no authorized match —",
                )
            )
        return results

    @app.get("/tickets")
    def list_tickets(user: UserContext = Depends(get_current_user)) -> list[dict[str, Any]]:
        with get_conn(app.state.db_path) as conn:
            rows = conn.execute(
                "SELECT ticket_id, subject, customer_name, status, priority, refund_amount, owner_team, updated_at "
                "FROM tickets WHERE tenant_id = ? ORDER BY ticket_id ASC",
                (user.tenant_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    @app.post("/ask", response_model=AskResponse)
    def ask(body: AskRequest, user: UserContext = Depends(get_current_user)) -> AskResponse:
        return handle_copilot_query(app.state.db_path, user, body.query)

    @app.get("/approvals", response_model=list[ApprovalRecord])
    def get_approvals(
        status_filter: str | None = Query(default=None, alias="status"),
        user: UserContext = Depends(get_current_user),
    ) -> list[ApprovalRecord]:
        return list_approvals(app.state.db_path, user.tenant_id, status_filter)

    @app.post("/approvals/{approval_id}/decide", response_model=ApprovalRecord)
    def decide(
        approval_id: str,
        body: ApprovalDecisionRequest,
        user: UserContext = Depends(get_current_user),
    ) -> ApprovalRecord:
        return decide_approval(app.state.db_path, user, approval_id, body.decision, body.note)

    @app.get("/audit", response_model=list[dict[str, Any]])
    def audit_entries(
        limit: int = Query(default=50, ge=1, le=200),
        user: UserContext = Depends(get_current_user),
    ) -> list[dict[str, Any]]:
        return list_audit_entries(app.state.db_path, user.tenant_id, limit)

    @app.get("/audit/verify", response_model=AuditVerifyResponse)
    def audit_verify(user: UserContext = Depends(get_current_user)) -> AuditVerifyResponse:
        return verify_audit_chain(app.state.db_path, user.tenant_id)

    @app.post("/audit/simulate-tamper", response_model=SimulateTamperResponse)
    def audit_simulate_tamper(user: UserContext = Depends(get_current_user)) -> SimulateTamperResponse:
        """Safely clones the DB into a temp sandbox, alters seq #1, and compares both chains."""
        return simulate_tamper_check(app.state.db_path, user.tenant_id)

    return app


app = create_app()
