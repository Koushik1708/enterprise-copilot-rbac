"""Real password hashing (stdlib scrypt), SQLite user directory, and HS256 bearer tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import settings
from app.db import get_conn
from app.schemas import Role, UserContext

bearer_scheme = HTTPBearer(auto_error=False)

DEMO_USERS: dict[str, UserContext] = {
    "u_viewer": UserContext(
        user_id="u_viewer",
        email="priya@acme.demo",
        display_name="Priya (Viewer)",
        tenant_id="tenant_acme",
        role="viewer",
        department="General",
    ),
    "u_support": UserContext(
        user_id="u_support",
        email="rohan@acme.demo",
        display_name="Rohan (Support Agent)",
        tenant_id="tenant_acme",
        role="support",
        department="Support",
    ),
    "u_ops": UserContext(
        user_id="u_ops",
        email="ananya@acme.demo",
        display_name="Ananya (Ops Lead)",
        tenant_id="tenant_acme",
        role="ops_lead",
        department="Operations",
    ),
    "u_admin": UserContext(
        user_id="u_admin",
        email="koushik@acme.demo",
        display_name="Koushik (Security Admin)",
        tenant_id="tenant_acme",
        role="admin",
        department="Executive",
    ),
    "u_globex_admin": UserContext(
        user_id="u_globex_admin",
        email="maya@globex.demo",
        display_name="Maya (Globex Admin - Other Tenant)",
        tenant_id="tenant_globex",
        role="admin",
        department="Executive",
    ),
}

DEMO_DEFAULT_PASSWORD = "demo1234"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def _row_to_user(row: dict | object) -> UserContext:
    return UserContext(
        user_id=row["user_id"],  # type: ignore[index]
        email=row["email"],  # type: ignore[index]
        display_name=row["display_name"],  # type: ignore[index]
        tenant_id=row["tenant_id"],  # type: ignore[index]
        role=row["role"],  # type: ignore[index]
        department=row["department"],  # type: ignore[index]
    )


def get_user_by_id(db_path: str, user_id: str) -> Optional[UserContext]:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, email, display_name, tenant_id, role, department FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    if row:
        return _row_to_user(row)
    return DEMO_USERS.get(user_id)


def list_all_users(db_path: str) -> list[UserContext]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT user_id, email, display_name, tenant_id, role, department FROM users ORDER BY tenant_id, role"
        ).fetchall()
    return [_row_to_user(r) for r in rows] if rows else list(DEMO_USERS.values())


def authenticate_email_password(db_path: str, email: str, password: str) -> UserContext:
    clean_email = email.strip().lower()
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT user_id, email, display_name, tenant_id, role, department, password_hash FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    return _row_to_user(row)


def _slugify_tenant(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return f"tenant_{slug or 'workspace'}"


def register_user(
    db_path: str,
    email: str,
    password: str,
    display_name: str,
    department: str = "General",
    new_tenant_name: Optional[str] = None,
) -> UserContext:
    """
    Least-privilege self-signup:
    - Joining the default workspace (`tenant_acme`) ALWAYS assigns `viewer` (cannot self-elevate!).
    - Supplying a NEW workspace name creates an isolated tenant where the founder is `admin`
      of ONLY their own tenant (cannot access `tenant_acme` or `tenant_globex`).
    """
    clean_email = email.strip().lower()
    if new_tenant_name and new_tenant_name.strip():
        tenant_id = _slugify_tenant(new_tenant_name)
        if tenant_id in ("tenant_acme", "tenant_globex"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cannot self-create reserved workspace '{tenant_id}'. Leave workspace blank to join as viewer.",
            )
        role: Role = "admin"
    else:
        tenant_id = "tenant_acme"
        role = "viewer"

    user_id = f"u_{uuid.uuid4().hex[:8]}"
    pw_hash = hash_password(password)
    with get_conn(db_path) as conn:
        existing = conn.execute("SELECT 1 FROM users WHERE email = ?", (clean_email,)).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        conn.execute(
            """
            INSERT INTO users (user_id, email, display_name, tenant_id, role, department, password_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, clean_email, display_name.strip(), tenant_id, role, department.strip(), pw_hash),
        )
    return UserContext(
        user_id=user_id,
        email=clean_email,
        display_name=display_name.strip(),
        tenant_id=tenant_id,
        role=role,
        department=department.strip(),
    )


def admin_create_user(
    db_path: str,
    admin: UserContext,
    email: str,
    password: str,
    display_name: str,
    role: Role,
    department: str,
) -> UserContext:
    clean_email = email.strip().lower()
    user_id = f"u_{uuid.uuid4().hex[:8]}"
    pw_hash = hash_password(password)
    with get_conn(db_path) as conn:
        existing = conn.execute("SELECT 1 FROM users WHERE email = ?", (clean_email,)).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        conn.execute(
            """
            INSERT INTO users (user_id, email, display_name, tenant_id, role, department, password_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, clean_email, display_name.strip(), admin.tenant_id, role, department.strip(), pw_hash),
        )
    return UserContext(
        user_id=user_id,
        email=clean_email,
        display_name=display_name.strip(),
        tenant_id=admin.tenant_id,
        role=role,
        department=department.strip(),
    )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    pad = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + pad)


def issue_token(user: UserContext) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(
        json.dumps(
            {
                "sub": user.user_id,
                "tenant_id": user.tenant_id,
                "role": user.role,
                "exp": int(time.time()) + settings.token_ttl_seconds,
            }
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url(sig)}"


def verify_token(token: str, db_path: str | None = None) -> UserContext:
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed bearer token")
    header, payload, sig_b64 = parts
    signing_input = f"{header}.{payload}".encode("ascii")
    expected_sig = _b64url(
        hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    )
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature")
    claims = json.loads(_b64url_decode(payload).decode("utf-8"))
    if claims.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    sub = claims.get("sub", "")
    user = get_user_by_id(db_path, sub) if db_path else DEMO_USERS.get(sub)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown principal")
    return user


def get_current_user(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> UserContext:
    if not creds or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token. Sign in first.",
        )
    return verify_token(creds.credentials, db_path=request.app.state.db_path)
