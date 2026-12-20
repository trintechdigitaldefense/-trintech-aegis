CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    owner_sub TEXT NOT NULL,
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 120),
    action_summary TEXT NOT NULL CHECK(length(action_summary) BETWEEN 1 AND 1000),
    risk_note TEXT NOT NULL DEFAULT '' CHECK(length(risk_note) <= 1000),
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
    requested_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_approvals_owner_requested
    ON approval_requests(owner_sub, requested_at DESC);
