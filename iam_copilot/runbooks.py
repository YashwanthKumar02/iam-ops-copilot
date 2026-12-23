"""Retrieval over runbooks: each `## ` section of runbooks/*.md is one chunk, ranked with BM25.

shortcut: keyword BM25, no embeddings. Upgrade to a vector store (pgvector, sqlite-vec)
when runbooks pass a few hundred sections or queries stop sharing words with the text.
"""
import math
import re
from collections import Counter
from pathlib import Path

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "runbooks"


def tokens(text):
    return re.findall(r"[a-z0-9]+", text.lower())


class Index:
    def __init__(self, folder=DEFAULT_DIR, k1=1.5, b=0.75):
        self.chunks = []
        for md in sorted(Path(folder).glob("*.md")):
            title = md.stem
            for part in re.split(r"(?m)^## ", md.read_text(encoding="utf-8"))[1:]:
                heading, _, body = part.partition("\n")
                self.chunks.append({"id": f"{title}#{heading.strip().lower().replace(' ', '-')}",
                                    "heading": heading.strip(), "text": body.strip(),
                                    "tf": Counter(tokens(title + " " + heading + " " + body))})
        self.k1, self.b = k1, b
        self.avgdl = sum(sum(c["tf"].values()) for c in self.chunks) / max(len(self.chunks), 1)
        df = Counter(t for c in self.chunks for t in c["tf"])
        n = len(self.chunks)
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}

    def search(self, query, k=3):
        q = tokens(query)
        scored = []
        for c in self.chunks:
            dl = sum(c["tf"].values())
            s = sum(self.idf.get(t, 0) * c["tf"][t] * (self.k1 + 1)
                    / (c["tf"][t] + self.k1 * (1 - self.b + self.b * dl / self.avgdl)) for t in q)
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: -x[0])
        return [{"id": c["id"], "heading": c["heading"], "text": c["text"], "score": round(s, 2)}
                for s, c in scored[:k]]
