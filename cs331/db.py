"""SQLite access and schema. login_attempts is append-only, enforced by triggers."""
import sqlite3

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT UNIQUE NOT NULL,
    pw_hash     BLOB NOT NULL,          -- bcrypt hash, salt is embedded in the hash
    is_admin    INTEGER NOT NULL DEFAULT 0,
    created_at  REAL NOT NULL
);

-- Every login attempt. The attempted password is NEVER stored.
CREATE TABLE IF NOT EXISTS login_attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    username    TEXT NOT NULL,
    ip          TEXT NOT NULL,
    user_exists INTEGER NOT NULL,
    result      TEXT NOT NULL,          -- success | fail_bad_password | fail_no_user | blocked_lockout | blocked_ratelimit
    latency_ms  REAL,
    label       TEXT                    -- ground truth from simulation scripts (NULL for real UI traffic)
);
CREATE INDEX IF NOT EXISTS idx_attempts_user_ts ON login_attempts(username, ts);
CREATE INDEX IF NOT EXISTS idx_attempts_ip_ts   ON login_attempts(ip, ts);

-- Integrity: the log cannot be edited or deleted through SQL.
CREATE TRIGGER IF NOT EXISTS login_attempts_no_update BEFORE UPDATE ON login_attempts
BEGIN SELECT RAISE(ABORT, 'login_attempts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS login_attempts_no_delete BEFORE DELETE ON login_attempts
BEGIN SELECT RAISE(ABORT, 'login_attempts is append-only'); END;

CREATE TABLE IF NOT EXISTS lockouts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL,
    locked_at    REAL NOT NULL,
    locked_until REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lockouts_user ON lockouts(username, locked_until);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    attack_type  TEXT NOT NULL,         -- brute_force | spraying | stuffing
    key_type     TEXT NOT NULL,         -- username | ip
    key_value    TEXT NOT NULL,
    window_start REAL NOT NULL,
    details      TEXT
);
"""


def connect(path=None):
    conn = sqlite3.connect(path or config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db(path=None):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
