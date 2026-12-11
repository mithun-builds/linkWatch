-- linkWatch schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS links (
  slug        TEXT PRIMARY KEY,          -- the token in /l/<slug>
  label       TEXT NOT NULL DEFAULT '',  -- what / who the link is for
  destination TEXT NOT NULL DEFAULT '',  -- the URL it redirects to
  grp         TEXT,                      -- optional group / campaign tag
  created_at  INTEGER NOT NULL,          -- epoch ms
  shared_at   INTEGER,                   -- epoch ms, set when you mark it "shared"
  note        TEXT
);

CREATE TABLE IF NOT EXISTS events (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  slug     TEXT NOT NULL,
  ts       INTEGER NOT NULL,            -- epoch ms
  ip_hash  TEXT,                         -- one-way hash of viewer IP (never the raw IP)
  ua       TEXT,
  referer  TEXT,
  country  TEXT,
  is_bot   INTEGER NOT NULL DEFAULT 0,   -- 1 = scanner/bot by user-agent signature
  city     TEXT                          -- opener city (Cloudflare geo)
);

-- IPs (one-way hashes) whose opens should never be counted, e.g. your own devices.
CREATE TABLE IF NOT EXISTS excludes (
  ip_hash    TEXT PRIMARY KEY,
  note       TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_slug ON events (slug);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events (ts);
