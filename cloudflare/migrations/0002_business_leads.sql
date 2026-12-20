CREATE TABLE IF NOT EXISTS leads (
    id TEXT PRIMARY KEY,
    owner_sub TEXT NOT NULL,
    organization TEXT NOT NULL CHECK(length(organization) BETWEEN 1 AND 120),
    service_interest TEXT NOT NULL DEFAULT '' CHECK(length(service_interest) <= 120),
    stage TEXT NOT NULL DEFAULT 'new' CHECK(stage IN ('new', 'contacted', 'discovery', 'proposal', 'won', 'lost')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_leads_owner_updated
    ON leads(owner_sub, updated_at DESC);
