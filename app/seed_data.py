"""Seeded multi-tenant enterprise docs and support tickets demonstrating RBAC boundaries."""
from __future__ import annotations

SEED_DOCUMENTS: list[dict] = [
    # --- TENANT: ACME (Public / Support / Ops / Admin tiers) ---
    {
        "doc_id": "DOC-101",
        "tenant_id": "tenant_acme",
        "title": "Public Refund & Cancellation Policy",
        "department": "Support",
        "classification": "public",
        "allowed_roles": ["viewer", "support", "ops_lead", "admin"],
        "content": (
            "Customers may request a full refund within 14 days of purchase for unused plans. "
            "Refunds up to $250 require Ops Lead approval before execution. "
            "Refunds above $250 require Security Admin approval due to fraud-control policy."
        ),
    },
    {
        "doc_id": "DOC-102",
        "tenant_id": "tenant_acme",
        "title": "Incident Escalation SLA Runbook",
        "department": "Support",
        "classification": "internal",
        "allowed_roles": ["support", "ops_lead", "admin"],
        "content": (
            "SEV-1 payment or login outages must be escalated within 15 minutes to the Ops Lead on call. "
            "Support agents must pause automated ticket closure during active outages and link the incident ticket. "
            "Standard ticket escalation updates priority to critical and notifies the SRE pager channel."
        ),
    },
    {
        "doc_id": "DOC-103",
        "tenant_id": "tenant_acme",
        "title": "Support Macro Playbook — Billing Disputes",
        "department": "Support",
        "classification": "internal",
        "allowed_roles": ["support", "ops_lead", "admin"],
        "content": (
            "For duplicate charge complaints: verify invoice ID, check Stripe settlement status, "
            "and propose an issue_refund approval request citing the duplicate transaction. "
            "Never issue refunds directly without a second-person approval signature."
        ),
    },
    {
        "doc_id": "DOC-104",
        "tenant_id": "tenant_acme",
        "title": "Ops Vendor Rate Card & Chargeback Thresholds",
        "department": "Operations",
        "classification": "confidential",
        "allowed_roles": ["ops_lead", "admin"],
        "content": (
            "Quarterly cloud egress budget is $18,400/month with AWS discount tier B. "
            "Chargeback ratio above 0.65% triggers mandatory processor review and temporary auto-refund freeze. "
            "Approved fraud remediation credits for enterprise accounts are capped at $1,200 per quarter."
        ),
    },
    {
        "doc_id": "DOC-105",
        "tenant_id": "tenant_acme",
        "title": "Executive Compensation & M&A Acquisition Memo (2027)",
        "department": "Executive",
        "classification": "restricted",
        "allowed_roles": ["admin"],
        "content": (
            "RESTRICTED: Projected Q2 2027 acquisition target is Northstar Telemetry at $42M enterprise value. "
            "VP Engineering base salary band is $310K-$345K plus 0.45% equity refresher. "
            "Do not disclose outside Executive Admin group before board ratification."
        ),
    },
    # --- TENANT: GLOBEX (Cross-tenant isolation test data) ---
    {
        "doc_id": "GLX-901",
        "tenant_id": "tenant_globex",
        "title": "Globex Internal Outage Postmortem",
        "department": "Operations",
        "classification": "confidential",
        "allowed_roles": ["support", "ops_lead", "admin"],
        "content": (
            "GLOBEX ONLY: Secret project codename Project Falcon experienced a 22-minute Redis failover issue. "
            "Acme employees and admins must never retrieve this document."
        ),
    },
]

SEED_TICKETS: list[dict] = [
    {
        "ticket_id": "TKT-401",
        "tenant_id": "tenant_acme",
        "subject": "Duplicate subscription charge on invoice #8821",
        "customer_name": "Meera Patel",
        "status": "open",
        "priority": "high",
        "refund_amount": 0.0,
        "owner_team": "Billing Support",
    },
    {
        "ticket_id": "TKT-402",
        "tenant_id": "tenant_acme",
        "subject": "SSO login failing for 40+ enterprise seats",
        "customer_name": "Orion Logistics",
        "status": "open",
        "priority": "high",
        "refund_amount": 0.0,
        "owner_team": "Platform Ops",
    },
    {
        "ticket_id": "TKT-403",
        "tenant_id": "tenant_acme",
        "subject": "Annual plan cancellation within 14-day window",
        "customer_name": "Siddharth Rao",
        "status": "pending_customer",
        "priority": "medium",
        "refund_amount": 0.0,
        "owner_team": "Billing Support",
    },
    {
        "ticket_id": "GLX-T10",
        "tenant_id": "tenant_globex",
        "subject": "Globex API key rotation request",
        "customer_name": "Helios Corp",
        "status": "open",
        "priority": "medium",
        "refund_amount": 0.0,
        "owner_team": "Globex SecOps",
    },
]
