from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet


def _load_dotenv_if_present() -> None:
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.exists():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


_load_dotenv_if_present()

ROLE_HIERARCHY: dict[str, int] = {
    "viewer": 1,
    "support": 2,
    "ops_lead": 3,
    "admin": 4,
}

# Roles permitted to request write actions (all writes STILL pause for approval)
WRITE_REQUEST_ROLES: FrozenSet[str] = frozenset({"support", "ops_lead", "admin"})

# Roles permitted to approve/reject pending write actions (cannot approve own request)
APPROVER_ROLES: FrozenSet[str] = frozenset({"ops_lead", "admin"})

# High-value refund threshold requiring admin approval (not just ops_lead)
HIGH_VALUE_REFUND_LIMIT: float = 250.0


@dataclass(frozen=True)
class Settings:
    app_name: str = "Permission-Aware Enterprise Copilot"
    app_version: str = "1.0.0"
    db_path: str = os.getenv("DB_PATH", "./data/copilot.db")
    jwt_secret: str = os.getenv("JWT_SECRET", "dev-only-secret-change-in-production")
    token_ttl_seconds: int = int(os.getenv("TOKEN_TTL_SECONDS", "3600"))
    llm_provider: str = os.getenv("LLM_PROVIDER", "local").lower()
    ollama_url: str = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "gemma3:4b")
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    max_retrieval_chunks: int = 3


settings = Settings()
