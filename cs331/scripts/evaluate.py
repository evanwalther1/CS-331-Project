"""Score the run: defense effect, detection precision/recall, false positives, latency.

Compares alerts against the ground-truth labels the simulation scripts attached.
"""
import argparse
import json
from collections import Counter

import common  # noqa: F401
import config
from db import connect

ATTACKS = ["brute_force", "spraying", "stuffing"]
CHECKED = ("success", "fail_bad_password", "fail_no_user")


def evaluate(db_path=None):
    conn = connect(db_path or config.DB_PATH)
    out = {"by_label": {}, "detection": {}, "false_positives": {}, "latency_ms": {}}

    for r in conn.execute(
            f"""SELECT COALESCE(label,'unlabeled') label, COUNT(*) attempts,
                       SUM(result IN {CHECKED}) checked, SUM(result LIKE 'blocked%') blocked,
                       SUM(result='success') successes, COUNT(DISTINCT username) users
                FROM login_attempts GROUP BY label"""):
        out["by_label"][r["label"]] = dict(r)

    # Precision: each alert is a TP if most attempts it covers carry the matching label.
    alerts = conn.execute("SELECT * FROM alerts").fetchall()
    per_type = {t: {"alerts": 0, "tp": 0, "fp": 0, "detected_runs": 0} for t in ATTACKS}
    detected_labels = set()
    fp_alerts = []
    for a in alerts:
        col = "username" if a["key_type"] == "username" else "ip"
        labels = Counter(r[0] for r in conn.execute(
            f"SELECT COALESCE(label,'unlabeled') FROM login_attempts WHERE {col}=? AND ts BETWEEN ? AND ?",
            (a["key_value"], a["window_start"], a["ts"])))
        majority = labels.most_common(1)[0][0] if labels else None
        t = per_type[a["attack_type"]]
        t["alerts"] += 1
        if majority == a["attack_type"]:
            t["tp"] += 1
            detected_labels.add(a["attack_type"])
        else:
            t["fp"] += 1
            fp_alerts.append({"type": a["attack_type"], "key": a["key_value"], "majority_label": majority})
    for name, t in per_type.items():
        t["precision"] = round(t["tp"] / t["alerts"], 3) if t["alerts"] else None
        t["attack_present"] = name in out["by_label"]
        t["detected"] = name in detected_labels
    out["detection"] = per_type

    # False positives against legitimate users.
    blocked_normal = conn.execute(
        "SELECT COUNT(*), COUNT(DISTINCT username) FROM login_attempts WHERE label='normal' AND result LIKE 'blocked%'"
    ).fetchone()
    normal_users = out["by_label"].get("normal", {}).get("users", 0)
    out["false_positives"] = {
        "alerts_not_matching_label": fp_alerts,
        "normal_attempts_blocked": blocked_normal[0],
        "normal_users_blocked": blocked_normal[1],
        "normal_users_total": normal_users,
    }

    for r in conn.execute("SELECT result, COUNT(*) n, AVG(latency_ms) avg, MAX(latency_ms) mx FROM login_attempts GROUP BY result"):
        out["latency_ms"][r["result"]] = {"n": r["n"], "avg": round(r["avg"], 1), "max": round(r["mx"], 1)}
    conn.close()
    return out


def print_report(res, title=""):
    if title:
        print(f"\n=== {title} ===")
    print(f"{'label':<12}{'attempts':>9}{'checked':>9}{'blocked':>9}{'success':>9}")
    for k, v in res["by_label"].items():
        print(f"{k:<12}{v['attempts']:>9}{v['checked']:>9}{v['blocked']:>9}{v['successes']:>9}")
    print("\nDetection:")
    for k, v in res["detection"].items():
        print(f"  {k:<12} present={v['attack_present']!s:<6} detected={v['detected']!s:<6} "
              f"alerts={v['alerts']} precision={v['precision']}")
    fp = res["false_positives"]
    print(f"\nFalse positives: {len(fp['alerts_not_matching_label'])} mislabeled alerts; "
          f"{fp['normal_users_blocked']}/{fp['normal_users_total']} legitimate users blocked "
          f"({fp['normal_attempts_blocked']} attempts)")
    print("\nLatency (server-side ms):")
    for k, v in res["latency_ms"].items():
        print(f"  {k:<20} n={v['n']:<5} avg={v['avg']:<8} max={v['mx'] if 'mx' in v else v['max']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    r = evaluate(a.db)
    print(json.dumps(r, indent=2)) if a.json else print_report(r)
