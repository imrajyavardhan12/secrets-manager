CREATE TABLE vault_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE secrets (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'all',
  description TEXT,
  tags TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER,
  UNIQUE(key, environment)
);

CREATE INDEX idx_secrets_key ON secrets(key);
CREATE INDEX idx_secrets_env ON secrets(environment);
CREATE INDEX idx_secrets_updated ON secrets(updated_at);
CREATE INDEX idx_secrets_expires ON secrets(expires_at);

CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  last_synced_at INTEGER
);

CREATE INDEX idx_projects_path ON projects(path);

CREATE TABLE project_secrets (
  project_id TEXT NOT NULL,
  secret_id TEXT NOT NULL,
  added_at INTEGER NOT NULL,
  PRIMARY KEY (project_id, secret_id),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
  FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE
);

CREATE INDEX idx_project_secrets_project ON project_secrets(project_id);
CREATE INDEX idx_project_secrets_secret ON project_secrets(secret_id);

CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  timestamp INTEGER NOT NULL,
  action TEXT NOT NULL,
  secret_key TEXT NOT NULL,
  environment TEXT NOT NULL,
  user TEXT NOT NULL,
  ip_address TEXT,
  metadata TEXT
);

CREATE INDEX idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_audit_secret ON audit_logs(secret_key);
CREATE INDEX idx_audit_action ON audit_logs(action);

INSERT INTO vault_meta (key, value) VALUES ('version', '1.0.0');
