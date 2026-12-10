-- linkWatch schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS recipients (
  slug        TEXT PRIMARY KEY,          -- the token in /cv/<slug> and /in/<slug>
  company     TEXT NOT NULL DEFAULT '',
  role        TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,          -- epoch ms
  sent_at     INTEGER,                   -- epoch ms, set when you mark it "sent"
  replied     INTEGER NOT NULL DEFAULT 0,-- 0/1, you toggle by hand
  resume_url  TEXT,                      -- optional per-recipient override
  linkedin_url TEXT,                     -- optional per-recipient override
  notes       TEXT
);

CREATE TABLE IF NOT EXISTS events (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  slug     TEXT NOT NULL,
  kind     TEXT NOT NULL,                -- 'cv' or 'in'
  ts       INTEGER NOT NULL,            -- epoch ms
  ip_hash  TEXT,                         -- one-way hash of viewer IP (never the raw IP)
  ua       TEXT,
  referer  TEXT,
  country  TEXT,
  is_bot   INTEGER NOT NULL DEFAULT 0    -- 1 = scanner/bot by user-agent signature
);

-- Default resume_url / linkedin_url the /cv and /in links point to.
-- Set these from the dashboard Settings panel; no redeploy needed.
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_slug ON events (slug);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events (ts);
