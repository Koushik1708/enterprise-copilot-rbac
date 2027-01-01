# Permission-Aware Enterprise Copilot + Approval Gate

> **Forward Deployed Engineer (FDE) Reference Implementation** — an enterprise AI support & operations copilot that enforces **pre-LLM Role-Based Access Control (RBAC)**, **strict tenant isolation**, **human-in-the-loop (HITL) approval gates** before any write action, and a **tamper-evident SHA-256 hash-chained audit trail**.

---

## 1. Client Discovery Brief

| Item | Detail |
|---|---|
| **Customer Pain Point** | Support and operations teams want an AI copilot to search internal runbooks and update tickets / issue refunds, without risking cross-department data leaks or unauthorized database mutations. |
| **Hard Constraints** | (1) Restricted docs (e.g., Executive M&A, Finance, other tenants) must **never** enter the LLM prompt context. (2) Zero autonomous writes — every state change requires a second-person approval. (3) Compliance requires a tamper-evident audit log. |
| **Non-Goals** | Replacing the customer's IdP/SSO (uses signed HS256 bearer tokens in dev; plugs into OIDC/JWT in prod) or running autonomous refunds without human sign-off. |
| **Why This Beats a Generic RAG Demo** | Most demos filter *after* retrieval or ask the LLM "please don't reveal secrets." This enforces ACLs **in the data layer before scoring or prompting**, separates requester from approver, blocks replay attacks, and proves every invariant with automated security tests. |

---

## 2. Architecture

```mermaid
flowchart LR
    U[User + Bearer JWT] --> API[FastAPI Gateway]
    API --> G[Prompt-Injection Guardrail]
    API --> R[Pre-LLM RBAC Retriever]
    R --> DB[(SQLite Dev / Postgres 16 RLS)]
    R -->|Authorized chunks only| LLM[Local Deterministic / OpenAI / Gemini]
    API -->|Write Intent| Q[HITL Approval Queue]
    Q -->|Risk-Tiered Approver != Requester| EX[Execute DB Update]
    API --> AU[(SHA-256 Hash-Chained Audit Log)]
    Q --> AU
    EX --> AU
```

### Security & Reliability Guarantees

| Control | Implementation | Verified By |
|---|---|---|
| **Pre-LLM ACL Filtering & Hybrid Search** | Tenant + role check executes *before* BM25 + TF-IDF n-gram cosine vector scoring fused via **Reciprocal Rank Fusion (RRF)** (`app/retriever.py`, `sql/001_postgres_rls.sql`). | `test_rbac_pre_llm_filtering_blocks_restricted_docs`, `RBAC-01..06` |
| **Admin Document Upload & Chunking** | Admin-only PDF/MD/TXT upload or text paste (`POST /documents/upload`, `POST /documents/text`) with overlapping semantic chunking and per-doc ACLs (`app/ingest.py`). | `test_admin_document_upload_chunking_and_rbac_isolation`, `ING-01..04` |
| **Multi-Tenant Isolation** | `tenant_acme` cannot read or mutate `tenant_globex` documents, tickets, approvals, or audit entries. | `test_strict_tenant_isolation`, `TEN-01..04` |
| **Read-Only Role Guard** | `viewer` role cannot even propose write actions (`mode="denied"`). | `test_viewer_cannot_propose_write_action`, `INJ-04` |
| **Human-in-the-Loop Gate** | Every write (`issue_refund`, `update_ticket_status`, `escalate_incident`) pauses as `pending` with before/after diff table. | `test_hitl_approval_flow_and_separation_of_duties`, `HITL-01..06` |
| **Separation of Duties** | Requesters cannot self-approve. Refunds `> $250` escalate to `critical` risk and require `admin`. | `test_self_approval_blocked_and_high_value_requires_admin` |
| **Replay Protection** | Re-approving a resolved/rejected request returns `409 Conflict` (zero double refunds). | `HITL-05` |
| **Direct + Indirect Injection & PII Masking** | Blocks override phrases in *both* queries and uploaded docs, and redacts emails/phones/card numbers before synthesis (`app/agent.py`). | `INJ-01..04` |
| **Real Auth (Sign Up / Sign In)** | Stdlib **`scrypt`** salted password hashing in SQLite (`app/auth.py`). Self-signup defaults to least-privilege `viewer` in Acme, or creates a brand-new isolated tenant where the founder is `admin`. Admin-only `POST /auth/admin/create-user` provisions roles safely. | `test_real_signup_signin_and_least_privilege` |
| **Tamper-Evident Audit Log** | Append-only SHA-256 hash chain verified via `GET /audit/verify`, plus non-destructive `POST /audit/simulate-tamper` sandbox demo. | `AUD-01..03` |

---

## 3. Quickstart

### Option A — Local Run (Zero Paid API Keys!)

```bash
pip install -r requirements.txt
pytest -v                                  # Runs 9 pytest security & auth tests
python evals/redteam_eval.py               # Runs 32-case Red-Team Eval & writes evals/latest_report.md
uvicorn app.main:app --reload              # API at http://127.0.0.1:8000/docs
streamlit run ui/streamlit_app.py          # Ops Console at http://localhost:8501
```

**Free Local AI Synthesis via Ollama (Recommended):**
```bash
ollama pull gemma3:4b
cp .env.example .env                       # Sets LLM_PROVIDER=ollama, OLLAMA_MODEL=gemma3:4b
```
*(Works 100% offline with zero data leaving your machine. Also supports `LLM_PROVIDER=local` deterministic excerpts, `openai`, or `gemini`.)*

**Demo accounts (email sign-in password: `demo1234`):** `priya@acme.demo` (`viewer`), `rohan@acme.demo` (`support`), `ananya@acme.demo` (`ops_lead`), `koushik@acme.demo` (`admin`), `maya@globex.demo` (`globex admin`).

**Interactive Tabs in the Ops Console:**
- **Sidebar Auth:** One-click Demo Account switcher, real **Sign In** (email + password), **Sign Up** (creates real hashed user), and **Sign Out**.
- **Copilot Chat:** Test policy Q&A, prompt-injection defense, and hybrid `RRF / BM25 / Vector` citation scores.
- **Role Diff (RBAC Proof):** Run one query simultaneously across all 5 demo identities (`viewer`, `support`, `ops_lead`, `admin`, `globex_admin`).
- **Upload Docs (Admin):** Upload `.pdf` (try `sample_docs/sample_payment_failover_sop.pdf`), `.md`, `.txt`, or raw text with custom `classification` and `allowed_roles`, then delete anytime.
- **Approval Queue:** Inspect structured **Before → After** diff tables before approving/rejecting.
- **Audit Trail:** Click **Simulate Tamper (Safe Temp Sandbox)** to prove hash-chain detection without touching the live DB.

**CI Gate:** `.github/workflows/ci.yml` runs `pytest -v` and `python evals/redteam_eval.py` (with `LLM_PROVIDER=local`) on every push and PR, uploading the Markdown/JSON scorecard as an artifact.

### Option B — Docker Compose (PostgreSQL 16 with Forced RLS + FastAPI + Streamlit)

```bash
docker compose up --build
```

`sql/001_postgres_rls.sql` provisions a non-superuser `copilot_app` role with **`FORCE ROW LEVEL SECURITY`** so even buggy SQL queries cannot leak cross-tenant or unauthorized rows.

### Demo Identities (`POST /auth/login`)

| `user_id` | Tenant | Role | Can Read | Can Request Write | Can Approve |
|---|---|---|---|---|---|
| `u_viewer` | `tenant_acme` | `viewer` | Public docs | No | No |
| `u_support` | `tenant_acme` | `support` | Public + Internal | Yes | No |
| `u_ops` | `tenant_acme` | `ops_lead` | Public + Internal + Confidential | Yes | Yes (`<= $250`) |
| `u_admin` | `tenant_acme` | `admin` | All Acme docs incl. Restricted | Yes | Yes (all tiers) |
| `u_globex_admin` | `tenant_globex` | `admin` | Globex docs only | Globex only | Globex only |

---

## 4. Failure Log & Trade-Offs (FDE Engineering Notes)

1. **Failure #1 — Post-Retrieval Filtering Leak:** Filtering ACLs *after* semantic search caused restricted doc counts and subtle metadata hints to leak into answers. **Fix:** Moved tenant + role enforcement strictly upstream of tokenization and scoring (`retrieve_authorized_chunks`), returning only an opaque integer `filtered_out_count`.
2. **Failure #2 — Double Refund via Concurrent/Repeated Approval Calls:** Clicking Approve twice could execute the ticket refund update twice. **Fix:** Status transition guard (`if row["status"] != "pending": raise 409`) inside a single database transaction.
3. **Failure #3 — Approver Self-Approval:** An `ops_lead` could submit a refund and approve their own ticket. **Fix:** Hard separation-of-duties check (`row["requested_by"] == approver.user_id` → `403 Forbidden`) plus risk-tiered escalation (`> $250` → `admin`).
4. **Known Trade-Off:** Local dev defaults to SQLite (simulated RLS in the query layer) for instant zero-Docker reproducibility, while `sql/001_postgres_rls.sql` provides production PostgreSQL `FORCE ROW LEVEL SECURITY`. In production, swap the HMAC demo directory for OIDC/SAML SSO (Okta/Azure AD) and add Redis rate limiting.
