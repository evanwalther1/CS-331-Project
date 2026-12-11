"""Create ~50 synthetic accounts (plus an admin) directly in the DB.

A few accounts get deliberately weak or reused passwords so the attacks have
something to find. Credentials go to data/accounts.csv (synthetic test data only).
"""
import argparse
import csv
import random
import secrets
import string
import time

import common  # noqa: F401  (sets sys.path)
import bcrypt
import config
from db import connect, init_db

FIRST = ["alex", "jordan", "sam", "taylor", "casey", "riley", "morgan", "jamie", "drew", "quinn",
         "avery", "parker", "reese", "skyler", "cameron", "blake", "logan", "hayden", "emerson", "rowan"]
LAST = ["smith", "lee", "garcia", "nguyen", "patel", "kim", "brown", "lopez", "clark", "young",
        "wright", "hill", "scott", "green", "adams", "baker", "nelson", "carter", "mitchell", "perez"]

# index -> password: weak accounts the attacks are designed to find
WEAK = {0: "password", 1: "123456", 2: "football", 3: "Summer2024!", 4: "Bulldogs#77", 5: "Kitty-1999"}
STUFFING_REUSED = [3, 4, 5]   # these passwords also appear in the simulated "leak"
BRUTE_FORCE_TARGET = 2


def strong_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(14))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=50)
    ap.add_argument("--admin-password", default="Admin-CS331-Demo!")
    ap.add_argument("--seed", type=int, default=331)
    args = ap.parse_args()

    random.seed(args.seed)
    names = random.sample([f"{f}.{l}" for f in FIRST for l in LAST], args.count)
    init_db()
    conn = connect()
    rows = []
    for i, name in enumerate(names):
        pw = WEAK.get(i) or strong_password()
        rows.append({"username": name, "password": pw, "role": (
            "brute_force_target" if i == BRUTE_FORCE_TARGET else
            "reused_in_leak" if i in STUFFING_REUSED else
            "weak" if i in WEAK else "normal")})
    rows.append({"username": "admin", "password": args.admin_password, "role": "admin"})

    t0 = time.perf_counter()
    for r in rows:
        h = bcrypt.hashpw(r["password"].encode(), bcrypt.gensalt(config.BCRYPT_ROUNDS))
        conn.execute("INSERT OR REPLACE INTO users (username, pw_hash, is_admin, created_at) VALUES (?,?,?,?)",
                     (r["username"], h, 1 if r["role"] == "admin" else 0, time.time()))
    conn.commit()
    conn.close()
    with open(common.ACCOUNTS_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["username", "password", "role"])
        w.writeheader()
        w.writerows(rows)
    dt = time.perf_counter() - t0
    print(f"Seeded {len(rows)} accounts in {dt:.1f}s (bcrypt cost {config.BCRYPT_ROUNDS}, "
          f"{dt / len(rows) * 1000:.0f} ms/hash). Admin login: admin / {args.admin_password}")


if __name__ == "__main__":
    main()
