"""CS 331 local demonstration: authentication, logging, defenses, alerts."""
import getpass
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
from flask import Flask, flash, redirect, render_template, request, session, url_for

ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "users.db"
LOCK_MINUTES = 15
FAIL_WINDOW_MINUTES = 10
IP_LIMIT_PER_MINUTE = 30
# Only use the comparison mode on your own local machine for the class experiment.
DEFENSES_ENABLED = os.environ.get("CS331_DISABLE_DEFENSES") != "1"

app = Flask(__name__)
# Secret is deliberately ephemeral. Sessions reset on a server restart.
app.secret_key = os.environ.get("CS331_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def now():
    return datetime.now(timezone.utc)


def stamp(dt=None):
    return (dt or now()).isoformat(timespec="seconds")


def db():
    conn = sqlite3.connect(DATABASE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def setup():
    with db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              is_admin INTEGER NOT NULL DEFAULT 0,
              locked_until TEXT
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              time TEXT NOT NULL,
              username TEXT NOT NULL,
              ip TEXT NOT NULL,
              result TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alerts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              time TEXT NOT NULL,
              attack_type TEXT NOT NULL,
              subject TEXT NOT NULL,
              description TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_login_time ON login_attempts(time);
            CREATE INDEX IF NOT EXISTS idx_login_user ON login_attempts(username, time);
            CREATE INDEX IF NOT EXISTS idx_login_ip ON login_attempts(ip, time);
        """)


def valid_password(password):
    # bcrypt 5 rejects passwords over 72 bytes. Keep the demo rule simple.
    return 8 <= len(password) and len(password.encode("utf-8")) <= 72


def create_user(username, password, admin=False):
    username = username.strip()
    if not username or len(username) > 50 or not valid_password(password):
        return False
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")
    try:
        with db() as conn:
            conn.execute("INSERT INTO users(username,password_hash,is_admin) VALUES(?,?,?)",
                         (username, hashed, int(admin)))
        return True
    except sqlite3.IntegrityError:
        return False


def alert_once(conn, kind, subject, description):
    cutoff = stamp(now() - timedelta(minutes=5))
    old = conn.execute("""SELECT id FROM alerts WHERE attack_type=? AND subject=?
                          AND time>=? LIMIT 1""", (kind, subject, cutoff)).fetchone()
    if not old:
        conn.execute("INSERT INTO alerts(time,attack_type,subject,description) VALUES(?,?,?,?)",
                     (stamp(), kind, subject, description))


def detect(conn, username, ip):
    """Rule-based indications, not definitive attribution of attacker intent."""
    last5 = stamp(now() - timedelta(minutes=5))
    last10 = stamp(now() - timedelta(minutes=10))
    bad = ("failed", "locked", "rate_limited")
    count = conn.execute("""SELECT COUNT(*) FROM login_attempts
        WHERE username=? AND time>=? AND result IN (?,?,?)""",
        (username, last5, *bad)).fetchone()[0]
    if count >= 10:
        alert_once(conn, "Brute force", username, f"{count} denied attempts within 5 minutes")

    # Spraying: a single source fails on many REAL accounts, 1–2 times each.
    rows = conn.execute("""SELECT a.username,COUNT(*) AS failures
        FROM login_attempts a JOIN users u ON a.username=u.username
        WHERE a.ip=? AND a.time>=? AND a.result IN (?,?,?)
        GROUP BY a.username""", (ip, last10, *bad)).fetchall()
    gentle = sum(1 for row in rows if 1 <= row["failures"] <= 2)
    if gentle >= 5:
        alert_once(conn, "Password spraying", ip,
                   f"Failed on {gentle} known accounts with 1–2 tries each")

    # Stuffing-like indicator: many usernames tried, mostly nonexistent.
    rows = conn.execute("""SELECT a.username,MAX(CASE WHEN u.id IS NOT NULL THEN 1 ELSE 0 END) AS exists_user
        FROM login_attempts a LEFT JOIN users u ON a.username=u.username
        WHERE a.ip=? AND a.time>=? AND a.result IN (?,?,?)
        GROUP BY a.username""", (ip, last10, *bad)).fetchall()
    if len(rows) >= 10 and sum(not row["exists_user"] for row in rows) / len(rows) >= 0.7:
        alert_once(conn, "Suspected credential stuffing", ip,
                   f"Tried {len(rows)} distinct usernames, mostly nonexistent")


def log_attempt(conn, username, ip, result):
    conn.execute("INSERT INTO login_attempts(time,username,ip,result) VALUES(?,?,?,?)",
                 (stamp(), username, ip, result))
    detect(conn, username, ip)


@app.get("/")
def home():
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        if password != confirmation:
            flash("Passwords do not match.")
        elif not valid_password(password):
            flash("Use a password at least 8 characters long (72 UTF-8 bytes max).")
        elif create_user(username, password):
            flash("Account created. You can now log in.")
            return redirect(url_for("home"))
        else:
            flash("Could not create account. Choose a different username.")
    return render_template("register.html")


@app.post("/login")
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    # Do not trust a client-supplied X-Forwarded-For header. Local demo uses the
    # network address Flask actually sees.
    ip = request.remote_addr or "unknown"
    cutoff10 = stamp(now() - timedelta(minutes=FAIL_WINDOW_MINUTES))
    cutoff1 = stamp(now() - timedelta(minutes=1))
    with db() as conn:
        account = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if DEFENSES_ENABLED:
            ip_attempts = conn.execute("""SELECT COUNT(*) FROM login_attempts
                WHERE ip=? AND time>=?""", (ip, cutoff1)).fetchone()[0]
            if ip_attempts >= IP_LIMIT_PER_MINUTE:
                log_attempt(conn, username, ip, "rate_limited")
                flash("Login temporarily unavailable. Try again later.")
                return redirect(url_for("home"))
            if account and account["locked_until"] and account["locked_until"] > stamp():
                log_attempt(conn, username, ip, "locked")
                flash("Login temporarily unavailable. Try again later.")
                return redirect(url_for("home"))

        ok = bool(account and len(password.encode("utf-8")) <= 72 and bcrypt.checkpw(password.encode("utf-8"),
                                              account["password_hash"].encode("ascii")))
        if ok:
            if account["locked_until"]:
                conn.execute("UPDATE users SET locked_until=NULL WHERE id=?", (account["id"],))
            log_attempt(conn, username, ip, "success")
            session.clear()
            session["user_id"] = account["id"]
            session["username"] = username
            session["is_admin"] = bool(account["is_admin"])
            flash("Login successful.")
            return redirect(url_for("dashboard" if account["is_admin"] else "welcome"))

        log_attempt(conn, username, ip, "failed")
        if account and DEFENSES_ENABLED:
            failures = conn.execute("""SELECT COUNT(*) FROM login_attempts
                WHERE username=? AND time>=? AND result='failed'""",
                (username, cutoff10)).fetchone()[0]
            if failures >= 5:
                until = stamp(now() + timedelta(minutes=LOCK_MINUTES))
                conn.execute("UPDATE users SET locked_until=? WHERE id=?", (until, account["id"]))
        flash("Invalid username or password.")
        return redirect(url_for("home"))


@app.get("/welcome")
def welcome():
    if "user_id" not in session:
        return redirect(url_for("home"))
    return render_template("welcome.html", username=session["username"])


@app.get("/dashboard")
def dashboard():
    if not session.get("is_admin"):
        return ("Forbidden: admin account required", 403)
    with db() as conn:
        attempts = conn.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT 100").fetchall()
        alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50").fetchall()
        locked = conn.execute("SELECT username,locked_until FROM users WHERE locked_until>?",
                              (stamp(),)).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    return render_template("dashboard.html", attempts=attempts, alerts=alerts,
                           locked=locked, total=total, defenses=DEFENSES_ENABLED)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    setup()
    if len(sys.argv) > 1 and sys.argv[1] == "create-admin":
        username = input("Admin username: ").strip()
        password = getpass.getpass("Admin password (min 8 chars): ")
        print("Admin created." if create_user(username, password, admin=True)
              else "Could not create admin (invalid input or duplicate username).")
    else:
        print("LOCAL CLASS DEMO — defenses " + ("ON" if DEFENSES_ENABLED else "OFF (BENCHMARK ONLY)"))
        app.run(host="127.0.0.1", port=5000, debug=False)
