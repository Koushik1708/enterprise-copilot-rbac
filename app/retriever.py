"""Permission-FIRST Hybrid Retriever: pre-LLM ACL filter + BM25 + TF-IDF Vector + RRF."""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from typing import Tuple

from app.config import settings
from app.db import get_conn
from app.schemas import Citation, UserContext

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how",
    "in", "is", "it", "me", "my", "of", "on", "or", "our", "please", "show",
    "tell", "the", "this", "to", "what", "when", "where", "who", "with",
}


def _word_tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9_$-]+", text.lower())
    return [w for w in words if len(w) > 1 and w not in STOPWORDS]


def _char_ngrams(text: str, n: int = 3) -> list[str]:
    cleaned = re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()
    if len(cleaned) < n:
        return [cleaned] if cleaned else []
    padded = f" {cleaned} "
    return [padded[i : i + n] for i in range(len(padded) - n + 1)]


def _bm25_scores(q_tokens: list[str], corpus_tokens: list[list[str]]) -> list[float]:
    n_docs = len(corpus_tokens)
    df: Counter[str] = Counter()
    for toks in corpus_tokens:
        for t in set(toks):
            df[t] += 1
    avgdl = sum(len(t) for t in corpus_tokens) / max(n_docs, 1)
    k1, b = 1.2, 0.75
    scores: list[float] = []
    for toks in corpus_tokens:
        tf = Counter(toks)
        dl = len(toks)
        s = 0.0
        for qt in q_tokens:
            if qt in tf:
                idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
                freq = tf[qt]
                s += idf * (freq * (k1 + 1)) / max(freq + k1 * (1 - b + b * dl / max(avgdl, 1.0)), 1e-6)
        scores.append(s)
    return scores


def _cosine_ngram_scores(query: str, texts: list[str]) -> list[float]:
    """Zero-dependency subword/word TF-IDF cosine similarity (handles typos & morphology offline)."""
    q_feats = Counter(_char_ngrams(query, 3) + _word_tokens(query))
    doc_feats = [Counter(_char_ngrams(t, 3) + _word_tokens(t)) for t in texts]
    n_docs = len(doc_feats)
    df: Counter[str] = Counter()
    for f in doc_feats:
        for k in f:
            df[k] += 1

    def idf(k: str) -> float:
        return math.log((1 + n_docs) / (1 + df.get(k, 0))) + 1.0

    q_vec = {k: (1 + math.log(v)) * idf(k) for k, v in q_feats.items() if v > 0}
    q_norm = math.sqrt(sum(val * val for val in q_vec.values())) or 1.0

    scores: list[float] = []
    for f in doc_feats:
        d_vec = {k: (1 + math.log(v)) * idf(k) for k, v in f.items() if v > 0}
        d_norm = math.sqrt(sum(val * val for val in d_vec.values())) or 1.0
        dot = sum(val * d_vec[k] for k, val in q_vec.items() if k in d_vec)
        scores.append(dot / (q_norm * d_norm))
    return scores


def retrieve_authorized_chunks(
    db_path: str,
    user: UserContext,
    query: str,
    top_k: int | None = None,
) -> Tuple[list[Citation], int]:
    """
    Returns (authorized_citations, filtered_out_chunk_count).
    Restricted chunks are NEVER tokenized, vectorized, ranked, or handed to the LLM.
    Uses hybrid BM25 + TF-IDF n-gram cosine similarity fused via Reciprocal Rank Fusion (RRF).
    """
    k = top_k or settings.max_retrieval_chunks
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT chunk_id, doc_id, title, department, classification, allowed_roles, content "
            "FROM doc_chunks WHERE tenant_id = ?",
            (user.tenant_id,),
        ).fetchall()

    authorized: list[dict] = []
    filtered_out = 0
    for r in rows:
        allowed = json.loads(r["allowed_roles"])
        if user.role in allowed:
            authorized.append(dict(r))
        else:
            filtered_out += 1

    if not authorized:
        return [], filtered_out

    q_tokens = _word_tokens(query)
    if not q_tokens:
        return [], filtered_out

    texts = [f"{d['title']} {d['department']} {d['content']}" for d in authorized]
    corpus_tokens = [_word_tokens(t) for t in texts]

    bm25 = _bm25_scores(q_tokens, corpus_tokens)
    vec = _cosine_ngram_scores(query, texts)

    # Filter out irrelevant chunks (require lexical match OR meaningful vector overlap)
    bm25_ranked = sorted(range(len(authorized)), key=lambda i: bm25[i], reverse=True)
    vec_ranked = sorted(range(len(authorized)), key=lambda i: vec[i], reverse=True)
    bm25_pos = {idx: rank for rank, idx in enumerate(bm25_ranked, start=1)}
    vec_pos = {idx: rank for rank, idx in enumerate(vec_ranked, start=1)}

    rrf_k = 60.0
    fused: list[tuple[float, int]] = []
    for i in range(len(authorized)):
        if bm25[i] <= 0.0 and vec[i] < 0.14:
            continue
        rrf = 0.0
        if bm25[i] > 0.0:
            rrf += 1.0 / (rrf_k + bm25_pos[i])
        if vec[i] >= 0.08:
            rrf += 1.0 / (rrf_k + vec_pos[i])
        fused.append((rrf, i))

    fused.sort(key=lambda x: (x[0], bm25[x[1]], vec[x[1]]), reverse=True)
    citations = [
        Citation(
            doc_id=authorized[i]["doc_id"],
            chunk_id=authorized[i]["chunk_id"],
            title=authorized[i]["title"],
            department=authorized[i]["department"],
            classification=authorized[i]["classification"],
            score=round(rrf * 100, 3),
            bm25_score=round(bm25[i], 3),
            vector_score=round(vec[i], 3),
            rrf_score=round(rrf, 5),
            snippet=authorized[i]["content"][:320],
        )
        for rrf, i in fused[:k]
    ]
    return citations, filtered_out
