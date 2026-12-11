"""Credential stuffing: replay a simulated 'leaked' username/password list from another site.

Most leaked usernames don't exist here; a few real users reused their password.
"""
import argparse
import random
import secrets

import requests

import common
from seed_users import FIRST, LAST


def build_leak(size=40, seed=7):
    rng = random.Random(seed)
    accounts = [a for a in common.load_accounts() if a["role"] != "admin"]
    real = {a["username"] for a in accounts}
    reused = [(a["username"], a["password"]) for a in accounts if a["role"] == "reused_in_leak"]
    others = rng.sample([a["username"] for a in accounts if a["role"] != "reused_in_leak"], 9)
    pairs = reused + [(u, secrets.token_urlsafe(8)) for u in others]
    while len(pairs) < size:   # fill with usernames that don't exist on our site
        u = f"{rng.choice(FIRST)}{rng.choice(LAST)}{rng.randint(10, 9999)}"
        if u not in real:
            pairs.append((u, secrets.token_urlsafe(8)))
    rng.shuffle(pairs)
    return pairs


def run(ip="203.0.113.30", size=40, base_url=common.BASE_URL):
    common.assert_local(base_url)
    tally, sess = common.Tally("stuffing"), requests.Session()
    for u, pw in build_leak(size):
        result, _ = common.attempt(sess, u, pw, ip, "stuffing", base_url)
        tally.add(result, u)
    return tally.report()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="203.0.113.30")
    ap.add_argument("--size", type=int, default=40)
    a = ap.parse_args()
    run(a.ip, a.size)
