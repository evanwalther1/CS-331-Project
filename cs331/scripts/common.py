"""Shared helpers for the simulation scripts. They only ever target localhost."""
import csv
import os
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
DATA = os.path.join(HERE, "data")
ACCOUNTS_CSV = os.path.join(DATA, "accounts.csv")
BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:5000")

STATUS_TO_RESULT = {302: "success", 401: "fail", 423: "blocked_lockout", 429: "blocked_ratelimit"}


def assert_local(base_url):
    host = base_url.split("//", 1)[-1].split("/", 1)[0].split(":")[0]
    if host not in ("127.0.0.1", "localhost"):
        sys.exit(f"Refusing to target {host}: these scripts only run against our local instance.")


def attempt(sess, username, password, ip, label, base_url=BASE_URL):
    """One login attempt. Returns (result, latency_seconds)."""
    t0 = time.perf_counter()
    r = sess.post(f"{base_url}/login", data={"username": username, "password": password},
                  headers={"X-Forwarded-For": ip, "X-Sim-Label": label}, allow_redirects=False)
    return STATUS_TO_RESULT.get(r.status_code, f"http_{r.status_code}"), time.perf_counter() - t0


def load_common_passwords():
    with open(os.path.join(DATA, "common_passwords.txt")) as f:
        return [line.strip() for line in f if line.strip()]


def load_accounts():
    with open(ACCOUNTS_CSV) as f:
        return list(csv.DictReader(f))


class Tally:
    """Counts outcomes so each script can report how much the defenses slowed it."""
    def __init__(self, name):
        self.name, self.counts, self.cracked, self.t0 = name, {}, [], time.perf_counter()

    def add(self, result, username=None):
        self.counts[result] = self.counts.get(result, 0) + 1
        if result == "success" and username:
            self.cracked.append(username)

    def summary(self):
        elapsed = time.perf_counter() - self.t0
        total = sum(self.counts.values())
        checked = self.counts.get("success", 0) + self.counts.get("fail", 0)
        return {"attack": self.name, "attempts": total, "password_checks": checked,
                "blocked": total - checked, "cracked": len(self.cracked), "cracked_accounts": self.cracked,
                "elapsed_s": round(elapsed, 2), "checks_per_s": round(checked / elapsed, 2) if elapsed else 0}

    def report(self):
        s = self.summary()
        print(f"[{s['attack']}] attempts={s['attempts']} checked={s['password_checks']} blocked={s['blocked']} "
              f"cracked={s['cracked']} {s['cracked_accounts']} time={s['elapsed_s']}s "
              f"effective guesses/s={s['checks_per_s']}")
        return s
