CREATE TABLE IF NOT EXISTS knowledge_items (
    id TEXT PRIMARY KEY,
    owner_sub TEXT NOT NULL,
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 160),
    category TEXT NOT NULL DEFAULT 'general' CHECK(length(category) <= 80),
    body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 12000),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_owner_updated
    ON knowledge_items(owner_sub, updated_at DESC);
