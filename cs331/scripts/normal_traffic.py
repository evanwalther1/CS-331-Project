"""Legitimate users logging in from their own IPs, with occasional typos (realistic noise)."""
import argparse
import random

import requests

import common


def run(typo_rate=0.15, base_url=common.BASE_URL, seed=1, ip_prefix="10.0.0."):
    common.assert_local(base_url)
    rng = random.Random(seed)
    accounts = [a for a in common.load_accounts() if a["role"] != "admin"]
    tally, sess = common.Tally("normal"), requests.Session()
    for i, a in enumerate(accounts):
        ip = f"{ip_prefix}{i + 10}"
        tries = rng.choice([1, 2]) if rng.random() < typo_rate else 0
        for _ in range(tries):   # typo: drop the last char or flip case of the first
            typo = a["password"][:-1] if rng.random() < 0.5 else a["password"].swapcase()
            tally.add(common.attempt(sess, a["username"], typo, ip, "normal", base_url)[0])
        result, _ = common.attempt(sess, a["username"], a["password"], ip, "normal", base_url)
        tally.add(result)
    return tally.report()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--typo-rate", type=float, default=0.15)
    a = ap.parse_args()
    run(a.typo_rate)
