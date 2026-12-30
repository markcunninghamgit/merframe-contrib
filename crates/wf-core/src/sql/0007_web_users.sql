CREATE TABLE web_users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE web_sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES web_users (username) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

CREATE INDEX web_sessions_username ON web_sessions (username);
