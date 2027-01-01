CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS apps (
  app_id TEXT PRIMARY KEY,
  app_name TEXT NOT NULL,
  status INTEGER DEFAULT 1,
  notice TEXT DEFAULT '',
  sig_md5 TEXT DEFAULT '',
  sig_sha1 TEXT DEFAULT '',
  sig_sha256 TEXT DEFAULT '',
  secret TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS bindings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id TEXT NOT NULL DEFAULT '',
  card_key TEXT NOT NULL,
  device_id TEXT DEFAULT '',
  bind_date TEXT DEFAULT '',
  banned INTEGER DEFAULT 0,
  expiry_date TEXT NOT NULL,
  note TEXT DEFAULT '',
  duration_days INTEGER DEFAULT 0,
  activated_at TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS api_tokens (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bindings_app ON bindings(app_id);
CREATE INDEX IF NOT EXISTS idx_bindings_key ON bindings(app_id, card_key);
-- 卡密列表按设备号搜索、概览按到期日统计，都靠这两个索引避免全表扫描
CREATE INDEX IF NOT EXISTS idx_bindings_device ON bindings(device_id);
CREATE INDEX IF NOT EXISTS idx_bindings_expiry ON bindings(expiry_date);
CREATE INDEX IF NOT EXISTS idx_tokens_expires ON api_tokens(expires_at);

-- 验证/心跳日志（后端自动保留 30 天）
CREATE TABLE IF NOT EXISTS verify_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id TEXT NOT NULL DEFAULT '',
  card_key TEXT NOT NULL DEFAULT '',
  device_id TEXT DEFAULT '',
  result TEXT DEFAULT '',
  message TEXT DEFAULT '',
  ip TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_logs_app ON verify_logs(app_id, id);
CREATE INDEX IF NOT EXISTS idx_logs_card ON verify_logs(card_key);
