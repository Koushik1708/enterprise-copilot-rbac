"""Document ingestion, PDF/MD/TXT extraction, and overlapping semantic chunking."""
from __future__ import annotations

import io
import json
import re
import uuid
from typing import Iterable

from pypdf import PdfReader

from app.audit import append_audit
from app.db import get_conn
from app.schemas import Classification, DocumentUploadResponse, Role, UserContext

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_CHUNK_CHARS = 420
DEFAULT_OVERLAP_CHARS = 80


def extract_text_from_bytes(filename: str, raw: bytes) -> tuple[str, str]:
    """Extracts clean plain text from PDF, Markdown, or TXT bytes."""
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError(f"File exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")
    low = filename.lower()
    if low.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(raw))
        pages = [(page.extract_text() or "").strip() for page in reader.pages]
        text = "\n\n".join(p for p in pages if p)
        if not text:
            raise ValueError("PDF contained no extractable text (may be scanned image).")
        return text, "pdf"
    if low.endswith(".md") or low.endswith(".markdown"):
        return raw.decode("utf-8", errors="replace").strip(), "markdown"
    if low.endswith(".txt"):
        return raw.decode("utf-8", errors="replace").strip(), "txt"
    raise ValueError("Unsupported file type. Upload .pdf, .md, or .txt.")


def chunk_text(
    text: str,
    chunk_chars: int = DEFAULT_CHUNK_CHARS,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
) -> list[str]:
    """Splits text along paragraph/sentence boundaries with overlap to keep citations intact."""
    cleaned = re.sub(r"\r\n?", "\n", text).strip()
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if not cleaned:
        return []
    if len(cleaned) <= chunk_chars:
        return [cleaned]

    chunks: list[str] = []
    start = 0
    n = len(cleaned)
    while start < n:
        end = min(start + chunk_chars, n)
        if end < n:
            # Prefer breaking on paragraph, newline, sentence, or whitespace
            window = cleaned[start:end]
            cut = max(
                window.rfind("\n\n"),
                window.rfind("\n"),
                window.rfind(". "),
                window.rfind(" "),
            )
            if cut > int(chunk_chars * 0.45):
                end = start + cut + (1 if window[cut] == "." else 0)
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= n:
            break
        # Advance overlap and snap forward to the next word/line boundary so chunks never start mid-word
        next_start = max(end - overlap_chars, start + 1)
        while next_start < end and not cleaned[next_start - 1].isspace():
            next_start += 1
        start = next_start if next_start < end else end
    return chunks


def ingest_document(
    db_path: str,
    user: UserContext,
    title: str,
    department: str,
    classification: Classification,
    allowed_roles: Iterable[Role],
    content: str,
    source_type: str = "text",
    doc_id: str | None = None,
) -> DocumentUploadResponse:
    roles = sorted(set(allowed_roles))
    if not roles:
        raise ValueError("allowed_roles cannot be empty.")
    text = content.strip()
    if len(text) < 20:
        raise ValueError("Document content must be at least 20 characters.")

    new_id = doc_id or f"DOC-{uuid.uuid4().hex[:6].upper()}"
    chunks = chunk_text(text)
    roles_json = json.dumps(roles)

    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO documents
                (doc_id, tenant_id, title, department, classification, allowed_roles, content)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (new_id, user.tenant_id, title.strip(), department.strip(), classification, roles_json, text),
        )
        conn.execute("DELETE FROM doc_chunks WHERE doc_id = ? AND tenant_id = ?", (new_id, user.tenant_id))
        conn.executemany(
            """
            INSERT INTO doc_chunks
                (chunk_id, doc_id, tenant_id, chunk_index, title, department, classification, allowed_roles, content)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    f"{new_id}#C{idx}",
                    new_id,
                    user.tenant_id,
                    idx,
                    title.strip(),
                    department.strip(),
                    classification,
                    roles_json,
                    ch,
                )
                for idx, ch in enumerate(chunks, start=1)
            ],
        )

    append_audit(
        db_path,
        user,
        event_type="document_ingested",
        target_id=new_id,
        details={
            "title": title.strip(),
            "classification": classification,
            "allowed_roles": roles,
            "chunk_count": len(chunks),
            "source_type": source_type,
        },
    )
    return DocumentUploadResponse(
        doc_id=new_id,
        tenant_id=user.tenant_id,
        title=title.strip(),
        department=department.strip(),
        classification=classification,
        allowed_roles=roles,  # type: ignore[arg-type]
        chunk_count=len(chunks),
        char_count=len(text),
        source_type=source_type,
    )


def delete_document(db_path: str, user: UserContext, doc_id: str) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute(
            "DELETE FROM documents WHERE doc_id = ? AND tenant_id = ?",
            (doc_id, user.tenant_id),
        )
        conn.execute(
            "DELETE FROM doc_chunks WHERE doc_id = ? AND tenant_id = ?",
            (doc_id, user.tenant_id),
        )
        deleted = cur.rowcount > 0
    if deleted:
        append_audit(
            db_path,
            user,
            event_type="document_deleted",
            target_id=doc_id,
            details={"reason": "admin_removed"},
        )
    return deleted
