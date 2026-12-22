CREATE TABLE IF NOT EXISTS credentials (
 id TEXT PRIMARY KEY, email TEXT NOT NULL, recipient TEXT NOT NULL,
 title_pl TEXT NOT NULL, title_en TEXT NOT NULL, hours REAL NOT NULL,
 start TEXT NOT NULL, end TEXT NOT NULL, issued TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('draft','issued','revoked')),
 public_slug TEXT UNIQUE, assets TEXT NOT NULL DEFAULT '{}',
 created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credentials_email_id ON credentials(email,id);
CREATE TABLE IF NOT EXISTS otp (
 id TEXT PRIMARY KEY, credential_id TEXT NOT NULL, purpose TEXT NOT NULL,
 digest TEXT NOT NULL, session_hash TEXT, consent_version TEXT, document_hash TEXT,
 expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, consumed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS otp_expires ON otp(expires);
CREATE TABLE IF NOT EXISTS sessions (
 hash TEXT PRIMARY KEY, credential_id TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires);
CREATE TABLE IF NOT EXISTS limits (
 key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
 id TEXT PRIMARY KEY, credential_id TEXT NOT NULL, action TEXT NOT NULL,
 actor TEXT NOT NULL, at INTEGER NOT NULL, consent_version TEXT, consent_text TEXT, document_hash TEXT
);
CREATE INDEX IF NOT EXISTS audit_credential ON audit(credential_id,at);
