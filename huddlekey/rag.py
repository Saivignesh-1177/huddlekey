"""Phase 3: tokenize-before-index RAG.

`ingest` runs each document through the firewall before it is chunked, so the
index file only ever holds tokens. Retrieval is TF-IDF in pure Python. A query
is tokenized the same way first; because the firewall reuses one token per
(tenant, class, value), a question that names a card finds the chunks that
mention that card without the card number being in the index.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

_TERM = re.compile(r"[a-z0-9_]+")
_STOP = set("a an the of for to in on at by is are was were be what which who how when where did does do "
            "and or with from this that it its as about".split())


def terms(text: str) -> list[str]:
    return [t for t in _TERM.findall(text.lower()) if t not in _STOP and len(t) > 1]


def chunk(text: str, size: int = 600) -> list[str]:
    """Paragraphs, packed up to about `size` characters."""
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    out, cur = [], ""
    for p in paras:
        if cur and len(cur) + len(p) + 2 > size:
            out.append(cur)
            cur = p
        else:
            cur = f"{cur}\n\n{p}" if cur else p
    if cur:
        out.append(cur)
    return out


class Index:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else None
        self.chunks: list[dict] = []   # {"doc", "i", "text", "tf"}
        if self.path and self.path.exists():
            self.chunks = json.loads(self.path.read_text(encoding="utf-8"))["chunks"]

    def add(self, doc: str, texts: list[str]) -> None:
        self.chunks = [c for c in self.chunks if c["doc"] != doc]
        for i, t in enumerate(texts):
            self.chunks.append({"doc": doc, "i": i, "text": t, "tf": dict(Counter(terms(t)))})

    def save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps({"version": 1, "chunks": self.chunks}), encoding="utf-8")

    def search(self, query: str, k: int = 3) -> list[tuple[float, dict]]:
        n = len(self.chunks)
        if not n:
            return []
        q = Counter(terms(query))
        df = Counter(t for c in self.chunks for t in c["tf"])
        idf = {t: math.log((n + 1) / (df.get(t, 0) + 1)) + 1 for t in q}
        qv = {t: c * idf[t] for t, c in q.items()}
        qn = math.sqrt(sum(v * v for v in qv.values())) or 1.0
        scored = []
        for c in self.chunks:
            dot = sum(qv[t] * c["tf"].get(t, 0) for t in qv)
            if dot <= 0:
                continue
            dn = math.sqrt(sum((cnt * (math.log((n + 1) / (df[t] + 1)) + 1)) ** 2 for t, cnt in c["tf"].items()))
            scored.append((dot / (qn * dn), c))
        scored.sort(key=lambda x: -x[0])
        return scored[:k]


def ingest(fw, index: Index, docs: list[tuple[str, str]], tenant: str, size: int = 600) -> dict:
    """docs: (doc id, text). Tokenize, then chunk, then index. Returns counts."""
    stats = {"docs": 0, "chunks": 0, "entities": {}, "new_tokens": 0}
    cache: dict = {}
    for doc, text in docs:
        r = fw.redact(text, tenant, "ingest", cache)
        parts = chunk(r.text, size)
        index.add(doc, parts)
        stats["docs"] += 1
        stats["chunks"] += len(parts)
        stats["new_tokens"] += r.new_tokens
        for e in r.entities:
            stats["entities"][e["type"]] = stats["entities"].get(e["type"], 0) + 1
        fw.b.ledger.append("ingest", tenant=tenant, doc=doc, sha256=hashlib.sha256(text.encode()).hexdigest(),
                           chunks=len(parts), entities=len(r.entities), outcome="ok")
    index.save()
    return stats


def ask(fw, index: Index, caller: str, purpose: str, question: str, k: int = 3, detokenize: bool = False,
        tools: list | None = None) -> dict:
    """Retrieve with the tokenized question, then send context + question through
    the firewall's chat path. Returns the chat response plus the retrieved chunk ids."""
    tenant = fw.tenant_of(caller)
    q = fw.redact(question, tenant, "query").text
    hits = index.search(q, k)
    context = "\n\n".join(c["text"] for _, c in hits)
    body = {"model": "rag", "messages": [
        {"role": "system", "content": "Answer from the context. Context:\n" + context},
        {"role": "user", "content": q}]}
    if tools:
        body["tools"] = tools
    resp = fw.chat(caller, purpose, body, detokenize=detokenize)
    resp["retrieved"] = [f"{c['doc']}#{c['i']}" for _, c in hits]
    return resp
