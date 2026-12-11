"""Brute force: one IP, one target account, many common passwords."""
import argparse

import requests

import common


def run(target=None, ip="203.0.113.10", base_url=common.BASE_URL, limit=50):
    common.assert_local(base_url)
    if target is None:
        target = next(a["username"] for a in common.load_accounts() if a["role"] == "brute_force_target")
    tally, sess = common.Tally("brute_force"), requests.Session()
    for pw in common.load_common_passwords()[:limit]:
        result, _ = common.attempt(sess, target, pw, ip, "brute_force", base_url)
        tally.add(result, target)
        if result == "success":
            break
    return tally.report()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target")
    ap.add_argument("--ip", default="203.0.113.10")
    ap.add_argument("--limit", type=int, default=50)
    a = ap.parse_args()
    run(a.target, a.ip, limit=a.limit)
