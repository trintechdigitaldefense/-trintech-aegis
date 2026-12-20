from .config import KNOWLEDGE_DIR

MAX_DOCUMENT_BYTES = 64_000
ALLOWED_SUFFIXES = {".md", ".txt"}

def retrieve(query: str):
    terms = {w.lower().strip(".,?!:;()[]{}") for w in query.split() if len(w) > 3}
    ranked = []
    if not KNOWLEDGE_DIR.exists() or not terms:
        return []
    root=KNOWLEDGE_DIR.resolve()
    for path in KNOWLEDGE_DIR.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in ALLOWED_SUFFIXES:
            continue
        if any(part.startswith(".") or part.lower() in {"clients","private","secrets","uploads"} for part in path.relative_to(KNOWLEDGE_DIR).parts):
            continue
        try:
            resolved=path.resolve(strict=True)
            if not resolved.is_relative_to(root) or resolved.stat().st_size > MAX_DOCUMENT_BYTES:
                continue
            body = resolved.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            continue
        score = sum(body.lower().count(term) for term in terms)
        if score:
            ranked.append((score, str(path.relative_to(KNOWLEDGE_DIR)), body[:3000]))
    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [{"document": name, "content": body} for _, name, body in ranked[:3]]
