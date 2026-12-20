from .config import KNOWLEDGE_DIR

def retrieve(query: str):
    terms = {w.lower().strip(".,?!:;()[]{}") for w in query.split() if len(w) > 3}
    ranked = []
    if not KNOWLEDGE_DIR.exists():
        return []
    for path in KNOWLEDGE_DIR.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".md", ".txt"}:
            continue
        if "clients" in path.parts:
            continue
        try:
            body = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        score = sum(body.lower().count(term) for term in terms)
        if score:
            ranked.append((score, path.name, body[:3000]))
    ranked.sort(key=lambda item: item[0], reverse=True)
    return [{"document": name, "content": body} for _, name, body in ranked[:3]]
