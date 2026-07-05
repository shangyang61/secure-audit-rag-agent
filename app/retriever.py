import math
import re
from collections import Counter
from pathlib import Path
from typing import List, Dict

TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]+|[\u4e00-\u9fff]")

def tokenize(text: str):
    return [t.lower() for t in TOKEN_RE.findall(text)]

class LocalVectorStore:
    def __init__(self, data_dir: str = "data/samples"):
        self.data_dir = Path(data_dir)
        self.docs: List[Dict] = []
        self.vectors: List[Counter] = []
        self._load()

    def _load(self):
        self.docs.clear(); self.vectors.clear()
        if not self.data_dir.exists():
            return
        for path in sorted(self.data_dir.glob("**/*")):
            if path.suffix.lower() not in {".md", ".txt"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for i, chunk in enumerate(self._split(text)):
                doc = {"source": f"{path.name}#chunk-{i+1}", "text": chunk}
                self.docs.append(doc)
                self.vectors.append(Counter(tokenize(chunk)))

    def _split(self, text: str, max_len: int = 900):
        paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
        chunks = []
        buf = ""
        for p in paras:
            if len(buf) + len(p) > max_len and buf:
                chunks.append(buf)
                buf = p
            else:
                buf = (buf + "\n\n" + p).strip()
        if buf:
            chunks.append(buf)
        return chunks

    def list_sources(self):
        return sorted({d["source"].split("#")[0] for d in self.docs})

    def search(self, query: str, top_k: int = 4):
        qv = Counter(tokenize(query))
        if not qv:
            return []
        scored = []
        qnorm = math.sqrt(sum(v*v for v in qv.values())) or 1.0
        for doc, dv in zip(self.docs, self.vectors):
            dot = sum(qv[t] * dv.get(t, 0) for t in qv)
            dnorm = math.sqrt(sum(v*v for v in dv.values())) or 1.0
            score = dot / (qnorm * dnorm)
            if score > 0:
                scored.append({"source": doc["source"], "score": round(score, 4), "snippet": doc["text"][:500]})
        return sorted(scored, key=lambda x: x["score"], reverse=True)[:top_k]
