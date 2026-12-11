"""Flask app: registration, login with defenses + logging, admin dashboard."""
import csv
import io
import re
import time
from datetime import datetime
from functools import wraps

import bcrypt
from flask import Flask, Response, abort, flash, redirect, render_template, request, session, url_for

import config
from db import connect, init_db
from detector import run_detection

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
# Compared against when the username doesn't exist, so a missing user costs the same
# time as a wrong password (no username enumeration by timing).
DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(config.BCRYPT_ROUNDS))
FAIL_RESULTS = ("fail_bad_password", "fail_no_user")


def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(config.BCRYPT_ROUNDS))


def client_ip():
    if config.TRUST_SIM_HEADERS and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr or "unknown"


@app.template_filter("dt")
def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


# ---------- defenses ----------
def is_rate_limited(conn, ip, now):
    n = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND ts>=?", (ip, now - 60)).fetchone()[0]
    return n >= config.RATE_LIMIT_PER_MIN


def active_lockout(conn, username, now):
    return conn.execute(
        "SELECT locked_until FROM lockouts WHERE username=? AND locked_until>? ORDER BY locked_until DESC LIMIT 1",
        (username, now),
    ).fetchone()


def maybe_lock(conn, username, now):
    last = conn.execute("SELECT MAX(locked_until) FROM lockouts WHERE username=?", (username,)).fetchone()[0] or 0
    since = max(now - config.LOCKOUT_WINDOW, last)
    fails = conn.execute(
        f"SELECT COUNT(*) FROM login_attempts WHERE username=? AND ts>=? AND result IN {FAIL_RESULTS}",
        (username, since),
    ).fetchone()[0]
    if fails >= config.LOCKOUT_THRESHOLD:
        conn.execute("INSERT INTO lockouts (username, locked_at, locked_until) VALUES (?,?,?)",
                     (username, now, now + config.LOCKOUT_DURATION))


# ---------- routes ----------
@app.route("/")
def index():
    return redirect(url_for("home") if session.get("user") else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")
    error = None
    if not USERNAME_RE.match(username):
        error = "Username must be 3-32 characters: letters, digits, _ . -"
    elif len(password) < 8:
        error = "Password must be at least 8 characters."
    elif password != confirm:
        error = "Passwords do not match."
    if not error:
        conn = connect()
        try:
            conn.execute("INSERT INTO users (username, pw_hash, created_at) VALUES (?,?,?)",
                         (username, hash_password(password), time.time()))
            conn.commit()
        except Exception:
            error = "That username is taken."
        finally:
            conn.close()
    if error:
        return render_template("register.html", error=error, username=username), 400
    flash("Account created. Please log in.")
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    t0 = time.perf_counter()
    username = request.form.get("username", "").strip()[:64]
    password = request.form.get("password", "")
    ip = client_ip()
    label = request.headers.get("X-Sim-Label") if config.TRUST_SIM_HEADERS else None
    now = time.time()

    conn = connect()
    try:
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        result = None
        # 1. Defense layer: blocked requests are logged but the password is never checked.
        if config.DEFENSES_ENABLED:
            if is_rate_limited(conn, ip, now):
                result = "blocked_ratelimit"
            elif active_lockout(conn, username, now):
                result = "blocked_lockout"
        # 2. Authentication: compare against the stored bcrypt hash.
        if result is None:
            if user:
                ok = bcrypt.checkpw(password.encode(), user["pw_hash"])
                result = "success" if ok else "fail_bad_password"
            else:
                bcrypt.checkpw(password.encode(), DUMMY_HASH)
                result = "fail_no_user"
        latency_ms = (time.perf_counter() - t0) * 1000
        # 3. Append to the log (password is NOT stored).
        conn.execute(
            "INSERT INTO login_attempts (ts, username, ip, user_exists, result, latency_ms, label) VALUES (?,?,?,?,?,?,?)",
            (now, username, ip, 1 if user else 0, result, latency_ms, label),
        )
        if config.DEFENSES_ENABLED and result in FAIL_RESULTS:
            maybe_lock(conn, username, now)
        # 4. Detector.
        run_detection(conn, ip, username, now)
        conn.commit()
    finally:
        conn.close()

    if result == "success":
        session.clear()
        session["user"] = username
        session["is_admin"] = bool(user["is_admin"])
        return redirect(url_for("admin" if user["is_admin"] else "home"))
    if result == "blocked_ratelimit":
        return render_template("login.html", error="Too many attempts from your network. Wait a minute."), 429
    if result == "blocked_lockout":
        return render_template("login.html", error="Too many failed attempts. Try again later."), 423
    # Same message for unknown user and wrong password.
    return render_template("login.html", error="Invalid username or password.", username=username), 401


@app.route("/home")
def home():
    if not session.get("user"):
        return redirect(url_for("login"))
    return render_template("home.html", user=session["user"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- admin ----------
def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not session.get("is_admin"):
            abort(403)
        return f(*a, **kw)
    return wrapper


def _attempt_filters():
    clauses, params = [], []
    for field in ("username", "ip", "result", "label"):
        val = request.args.get(field, "").strip()
        if val:
            clauses.append(f"{field}=?")
            params.append(val)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


@app.route("/admin")
@admin_required
def admin():
    now = time.time()
    conn = connect()
    try:
        by_result = {r["result"]: r["n"] for r in conn.execute(
            "SELECT result, COUNT(*) n FROM login_attempts GROUP BY result")}
        alerts_by_type = {r["attack_type"]: r["n"] for r in conn.execute(
            "SELECT attack_type, COUNT(*) n FROM alerts GROUP BY attack_type")}
        active_locks = conn.execute(
            "SELECT username, MAX(locked_at) locked_at, MAX(locked_until) locked_until FROM lockouts "
            "WHERE locked_until>? GROUP BY username ORDER BY locked_until DESC", (now,)).fetchall()
        alerts = conn.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT 100").fetchall()
        top_ips = conn.execute(
            "SELECT ip, COUNT(*) total, SUM(result!='success') failed, COUNT(DISTINCT username) users "
            "FROM login_attempts GROUP BY ip ORDER BY failed DESC LIMIT 10").fetchall()
        where, params = _attempt_filters()
        attempts = conn.execute(
            f"SELECT * FROM login_attempts {where} ORDER BY id DESC LIMIT 200", params).fetchall()
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    finally:
        conn.close()
    return render_template(
        "admin.html", by_result=by_result, total=sum(by_result.values()), alerts_by_type=alerts_by_type,
        active_locks=active_locks, alerts=alerts, top_ips=top_ips, attempts=attempts,
        user_count=user_count, cfg=config, args=request.args)


@app.route("/admin/export.csv")
@admin_required
def export_csv():
    conn = connect()
    where, params = _attempt_filters()
    rows = conn.execute(f"SELECT * FROM login_attempts {where} ORDER BY id", params).fetchall()
    conn.close()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "ts", "username", "ip", "user_exists", "result", "latency_ms", "label"])
    for r in rows:
        w.writerow([r["id"], fmt_ts(r["ts"]), r["username"], r["ip"], r["user_exists"],
                    r["result"], f"{r['latency_ms']:.1f}", r["label"] or ""])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=login_attempts.csv"})


init_db()

if __name__ == "__main__":
    import os
    print(f"Defenses: {'ON' if config.DEFENSES_ENABLED else 'OFF'} | DB: {config.DB_PATH}")
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), threaded=True)
