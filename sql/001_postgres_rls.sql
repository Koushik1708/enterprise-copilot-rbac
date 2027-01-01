-- PostgreSQL 16 Row-Level Security (RLS) schema for production deployments.
-- Before each request, the API executes:
--   SET LOCAL app.tenant_id = '<tenant>';
--   SET LOCAL app.user_role = '<role>';
--   SET LOCAL app.user_id   = '<user_id>';
-- Even a buggy ORM query or SQL injection in retrieval cannot leak cross-tenant
-- or higher-privilege chunks when running as the non-superuser `copilot_app` role.

CREATE ROLE copilot_app NOINHERIT LOGIN PASSWORD 'copilot_app_dev';

CREATE TABLE IF NOT EXISTS documents (
    doc_id          TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    title           TEXT NOT NULL,
    department      TEXT NOT NULL,
    classification  TEXT NOT NULL,           -- public | internal | confidential | restricted
    allowed_roles   TEXT[] NOT NULL,         -- e.g. ARRAY['support','ops_lead','admin']
    content         TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id       TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    subject         TEXT NOT NULL,
    customer_name   TEXT NOT NULL,
    status          TEXT NOT NULL,           -- open | pending_customer | escalated | resolved
    priority        TEXT NOT NULL,           -- low | medium | high | critical
    refund_amount   NUMERIC(10,2) NOT NULL DEFAULT 0.00,
    owner_team      TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id     TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    payload_json    JSONB NOT NULL,
    before_json     JSONB NOT NULL,
    reason          TEXT NOT NULL,
    risk_level      TEXT NOT NULL,
    requested_by    TEXT NOT NULL,
    requester_role  TEXT NOT NULL,
    status          TEXT NOT NULL,           -- pending | approved | rejected
    decided_by      TEXT,
    decision_note   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq             BIGSERIAL PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    actor_role      TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    target_id       TEXT,
    details_json    JSONB NOT NULL,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enable and FORCE RLS so even table owners obey policies in prod
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets FORCE ROW LEVEL SECURITY;

ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;

-- Pre-LLM retrieval boundary: tenant match AND role in allowed_roles
CREATE POLICY documents_rbac_select ON documents
    FOR SELECT
    TO copilot_app
    USING (
        tenant_id = current_setting('app.tenant_id', true)
        AND current_setting('app.user_role', true) = ANY(allowed_roles)
    );

CREATE POLICY tickets_tenant_rw ON tickets
    FOR ALL
    TO copilot_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY approvals_tenant_rw ON approvals
    FOR ALL
    TO copilot_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Append-only audit log: app role can SELECT/INSERT only (no UPDATE/DELETE)
CREATE POLICY audit_select ON audit_log
    FOR SELECT TO copilot_app
    USING (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY audit_insert ON audit_log
    FOR INSERT TO copilot_app
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT ON documents TO copilot_app;
GRANT SELECT, INSERT, UPDATE ON tickets, approvals TO copilot_app;
GRANT SELECT, INSERT ON audit_log TO copilot_app;
GRANT USAGE, SELECT ON SEQUENCE audit_log_seq_seq TO copilot_app;
