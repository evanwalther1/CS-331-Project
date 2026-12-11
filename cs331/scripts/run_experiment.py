"""Full before/after experiment.

For DEFENSES=off and DEFENSES=on: fresh DB -> start app -> seed users -> normal traffic ->
brute force -> spraying -> stuffing -> normal traffic again -> evaluate.
Writes results/report.md and results/results.json.
"""
import argparse
import json
import os
import subprocess
import sys
import time

import requests

import common

RESULTS = os.path.join(common.ROOT, "results")


def wait_up(url, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if requests.get(url + "/login", timeout=1).status_code == 200:
                return
        except requests.ConnectionError:
            pass
        time.sleep(0.3)
    raise RuntimeError("app did not start")


def one_run(defenses, port, rounds):
    db_path = os.path.join(RESULTS, f"run_defenses_{defenses}.db")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db_path + suffix):
            os.remove(db_path + suffix)
    env = dict(os.environ, AUTH_DB=db_path, DEFENSES=defenses, BCRYPT_ROUNDS=str(rounds), PORT=str(port))
    base = f"http://127.0.0.1:{port}"
    print(f"\n##### DEFENSES={defenses.upper()} #####")
    subprocess.run([sys.executable, os.path.join(common.HERE, "seed_users.py")], env=env, check=True)
    proc = subprocess.Popen([sys.executable, os.path.join(common.ROOT, "app.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_up(base)
        import attack_bruteforce, attack_spray, attack_stuffing, normal_traffic, evaluate  # noqa: E401
        attacks = {
            "normal_before": normal_traffic.run(base_url=base, seed=1),
            "brute_force": attack_bruteforce.run(base_url=base),
            "spraying": attack_spray.run(base_url=base),
            "stuffing": attack_stuffing.run(base_url=base),
            "normal_after": normal_traffic.run(base_url=base, seed=2, ip_prefix="10.0.1."),
        }
    finally:
        proc.terminate()
        proc.wait()
    ev = evaluate.evaluate(db_path)
    evaluate.print_report(ev, f"Evaluation, defenses {defenses}")
    return {"attacks": attacks, "evaluation": ev}


def write_report(res, rounds):
    off, on = res["off"], res["on"]
    L = ["# Experiment results: defenses OFF vs ON", "",
         f"bcrypt cost {rounds}; lockout 5 fails/10 min -> 15 min; rate limit per IP per minute; "
         "50 synthetic accounts + normal traffic with typos.", "",
         "## Effect of defenses on each attack", "",
         "| Attack | Defenses | Attempts | Passwords actually checked | Blocked | Accounts cracked | Effective guesses/s |",
         "|---|---|---|---|---|---|---|"]
    for k in ("brute_force", "spraying", "stuffing"):
        for name, r in (("off", off), ("on", on)):
            a = r["attacks"][k]
            L.append(f"| {k} | {name} | {a['attempts']} | {a['password_checks']} | {a['blocked']} | "
                     f"{a['cracked']} | {a['checks_per_s']} |")
    L += ["", "## Detection quality", "",
          "| Attack | Defenses | Detected | Alerts | Precision |", "|---|---|---|---|---|"]
    for k in ("brute_force", "spraying", "stuffing"):
        for name, r in (("off", off), ("on", on)):
            d = r["evaluation"]["detection"][k]
            L.append(f"| {k} | {name} | {'yes' if d['detected'] else 'no'} | {d['alerts']} | {d['precision']} |")
    L += ["", "## False positives / availability cost", "",
          "| Defenses | Mislabeled alerts | Legit users blocked | Legit attempts blocked |", "|---|---|---|---|"]
    for name, r in (("off", off), ("on", on)):
        fp = r["evaluation"]["false_positives"]
        L.append(f"| {name} | {len(fp['alerts_not_matching_label'])} | "
                 f"{fp['normal_users_blocked']} / {fp['normal_users_total']} | {fp['normal_attempts_blocked']} |")
    L += ["", "## Login latency (server-side, ms)", "", "| Result | Defenses | n | avg | max |", "|---|---|---|---|---|"]
    for name, r in (("off", off), ("on", on)):
        for k, v in r["evaluation"]["latency_ms"].items():
            L.append(f"| {k} | {name} | {v['n']} | {v['avg']} | {v['max']} |")
    path = os.path.join(RESULTS, "report.md")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"\nReport written to {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=10, help="bcrypt cost for the experiment (12 is slower)")
    ap.add_argument("--port", type=int, default=5055)
    a = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    res = {d: one_run(d, a.port, a.rounds) for d in ("off", "on")}
    with open(os.path.join(RESULTS, "results.json"), "w") as f:
        json.dump(res, f, indent=2)
    write_report(res, a.rounds)


if __name__ == "__main__":
    main()
