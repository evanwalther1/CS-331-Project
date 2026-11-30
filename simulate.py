
"""Generate safe local-only login test traffic and save scenario labels separately."""
import argparse
import csv
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

parser = argparse.ArgumentParser()

parser.add_argument(
    "scenario",
    choices=["normal", "brute", "spray", "stuff"]
)

parser.add_argument(
    "--base",
    default="http://127.0.0.1:5000"
)

args = parser.parse_args()

url = urlsplit(args.base)

if url.hostname not in ("localhost", "127.0.0.1") or url.scheme != "http":
    parser.error(
        "Only http://127.0.0.1 or http://localhost are allowed"
    )

# Use 12 attempts per scenario.
# Repeated tests may activate the IP rate limit.

if args.scenario == "normal":
    attempts = [
        (
            f"testuser{i}",
            "DemoPass123!" if i % 4 else "mistyped"
        )
        for i in range(1, 13)
    ]

elif args.scenario == "brute":
    attempts = [
        ("testuser1", f"wrong{i:02d}")
        for i in range(12)
    ]

elif args.scenario == "spray":
    attempts = [
        (f"testuser{i}", "OneWrongPass")
        for i in range(1, 13)
    ]

else:
    attempts = [
        (f"missing{i}", "IncorrectPair")
        for i in range(12)
    ]

rows = []

with requests.Session() as client:
    for username, password in attempts:
        start = time.perf_counter()

        response = client.post(
            args.base + "/login",
            data={
                "username": username,
                "password": password
            },
            timeout=15,
            allow_redirects=False
        )

        latency_ms = round(
            (time.perf_counter() - start) * 1000,
            1
        )

        rows.append({
            "time_utc": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "scenario": args.scenario,
            "username": username,
            "http_status": response.status_code,
            "latency_ms": latency_ms
        })

        print(
            f"{username:14s} HTTP {response.status_code} "
            f"{latency_ms:6.1f} ms"
        )

filename = Path(f"results_{args.scenario}.csv")

with filename.open("w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=list(rows[0])
    )

    writer.writeheader()
    writer.writerows(rows)

print(f"Saved scenario labels and timings to {filename}")

print(
    "Average response time: "
    f"{statistics.mean(r['latency_ms'] for r in rows):.1f} ms"
)

print("Inspect the admin dashboard for alerts and lockout results.")
