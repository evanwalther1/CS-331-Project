"""Rule-based attack detector.

Runs after every login attempt, looking only at the IP and username involved.
Reads login_attempts, writes to alerts. One alert per (type, key) per window.
"""
import time

import config


def _already_alerted(conn, attack_type, key_value, since):
    return conn.execute(
        "SELECT 1 FROM alerts WHERE attack_type=? AND key_value=? AND ts>=? LIMIT 1",
        (attack_type, key_value, since),
    ).fetchone() is not None


def _raise(conn, attack_type, key_type, key_value, window_start, now, details):
    if _already_alerted(conn, attack_type, key_value, window_start):
        return None
    conn.execute(
        "INSERT INTO alerts (ts, attack_type, key_type, key_value, window_start, details) VALUES (?,?,?,?,?,?)",
        (now, attack_type, key_type, key_value, window_start, details),
    )
    return attack_type


def check_brute_force(conn, username, now):
    start = now - config.BF_WINDOW
    n = conn.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username=? AND ts>=? AND result!='success'",
        (username, start),
    ).fetchone()[0]
    if n >= config.BF_THRESHOLD:
        return _raise(conn, "brute_force", "username", username, start, now,
                      f"{n} failed attempts on '{username}' in {config.BF_WINDOW // 60} min")
    return None


def check_spraying(conn, ip, now):
    start = now - config.SPRAY_WINDOW
    rows = conn.execute(
        """SELECT username, MAX(user_exists) AS ex, COUNT(*) AS tries
           FROM login_attempts WHERE ip=? AND ts>=? AND result!='success'
           GROUP BY username""",
        (ip, start),
    ).fetchall()
    if not rows:
        return None
    existing = [r for r in rows if r["ex"]]
    nonexistent_frac = 1 - len(existing) / len(rows)
    if len(existing) < config.SPRAY_MIN_USERS or nonexistent_frac >= config.STUFF_MIN_NONEXISTENT:
        return None
    avg_tries = sum(r["tries"] for r in existing) / len(existing)
    if avg_tries > config.SPRAY_MAX_AVG_TRIES:
        return None
    return _raise(conn, "spraying", "ip", ip, start, now,
                  f"IP failed on {len(existing)} existing accounts, avg {avg_tries:.1f} tries each")


def check_stuffing(conn, ip, now):
    start = now - config.STUFF_WINDOW
    rows = conn.execute(
        """SELECT username, MAX(user_exists) AS ex, COUNT(*) AS tries
           FROM login_attempts WHERE ip=? AND ts>=? GROUP BY username""",
        (ip, start),
    ).fetchall()
    if len(rows) < config.STUFF_MIN_USERS:
        return None
    nonexistent_frac = sum(1 for r in rows if not r["ex"]) / len(rows)
    avg_tries = sum(r["tries"] for r in rows) / len(rows)
    if nonexistent_frac < config.STUFF_MIN_NONEXISTENT or avg_tries > config.STUFF_MAX_AVG_TRIES:
        return None
    return _raise(conn, "stuffing", "ip", ip, start, now,
                  f"IP tried {len(rows)} usernames, {nonexistent_frac:.0%} nonexistent, avg {avg_tries:.1f} tries")


def run_detection(conn, ip, username, now=None):
    now = now or time.time()
    fired = [check_brute_force(conn, username, now), check_spraying(conn, ip, now), check_stuffing(conn, ip, now)]
    return [f for f in fired if f]
