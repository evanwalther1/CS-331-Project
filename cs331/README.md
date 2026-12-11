# CS 331 — Password Authentication with Attacker Behavior Logger
Brandon Chacon, Evan Walther, Abigail Ames

Local Flask login system: bcrypt password storage, append-only login log, lockout and rate limiting,
a rule-based detector for brute force / password spraying / credential stuffing, an admin dashboard,
and scripts that attack **only our own localhost instance**.

## Quick start
```bash
pip install -r requirements.txt
python scripts/seed_users.py          # 50 synthetic users + admin (admin / Admin-CS331-Demo!)
python app.py                         # http://127.0.0.1:5000   (DEFENSES=off python app.py for the "before" case)
# in a second terminal:
python scripts/normal_traffic.py
python scripts/attack_bruteforce.py
python scripts/attack_spray.py
python scripts/attack_stuffing.py
python scripts/evaluate.py            # precision, false positives, latency
```
Log in as `admin` to see the dashboard at `/admin` (alerts, lockouts, top IPs, filterable log, CSV export).

**Full before/after experiment (one command):** `python scripts/run_experiment.py`
→ runs everything with defenses off, then on, on fresh databases, and writes `results/report.md` + `results/results.json`.

## Files
| File | Purpose |
|---|---|
| `app.py` | Flask routes: register, login (defense → bcrypt check → log → detector), admin dashboard, CSV export |
| `db.py` | SQLite schema. Triggers make `login_attempts` append-only (UPDATE/DELETE abort) |
| `detector.py` | Detection rules, writes to `alerts` |
| `config.py` | All thresholds; env overrides (`DEFENSES`, `BCRYPT_ROUNDS`, `RATE_LIMIT_PER_MIN`, `AUTH_DB`) |
| `scripts/` | Seeding, attack simulations, normal traffic, evaluation, experiment runner |

## How the design doc maps to the code
- **Authentication / confidentiality:** bcrypt with a per-hash salt (cost 12 by default). Unknown usernames are checked against a dummy hash so they take the same time as a wrong password, and both get the same error message.
- **Availability:** 5 failures in 10 min → account locked 15 min (temporary). Per-IP limit of 20 attempts/min. Blocked requests are logged but the password is never checked.
- **Integrity:** SQLite triggers reject any UPDATE or DELETE on `login_attempts`.
- **Logging:** time, username, IP, whether the user exists, result, server latency, simulation label. **Attempted passwords are never stored.**
- **Detection rules:** brute force ≥10 failures on one username in 5 min; spraying = one IP fails on ≥5 existing usernames in 10 min, ≤2 tries each, mostly real usernames; stuffing = one IP tries ≥10 usernames, ≥50% nonexistent, ~1 try each.
- **Labels:** scripts send `X-Sim-Label` and a simulated `X-Forwarded-For` IP; `evaluate.py` scores alerts against them.

## Results from our run (bcrypt cost 10)
| Attack | Defenses | Passwords checked | Blocked | Accounts cracked |
|---|---|---|---|---|
| Brute force | off / on | 30 / 5 | 0 / 45 | 1 / 0 |
| Spraying | off / on | 99 / 19 | 0 / 80 | 2 / 1 |
| Stuffing | off / on | 40 / 20 | 0 / 20 | 3 / 2 |

All three attack types were detected in both runs with precision 1.0 and no false alerts. With defenses on,
1 of 50 legitimate users was blocked: the brute-force target got locked out (the availability tradeoff from the design doc).
bcrypt check ≈ 60 ms; blocked requests ≈ 0.5 ms. Full tables are in `results/report.md`.

## Caveats (be honest about these in the write-up)
- The attacks finish in seconds, so the meaningful numbers are *passwords checked* and *accounts cracked*, not guesses/second. A real attacker would wait out the 60-second rate-limit window; at 20/min the ceiling is 1,200 guesses/hour per IP.
- Stuffing still cracked 2 reused-password accounts with defenses on. Lockout and rate limiting can't stop a correct password on the first try. That's the case for MFA (future work).
- Precision of 1.0 comes from clean, well-separated simulated traffic. Real traffic (shared NAT IPs, distributed attackers) would be noisier, and attacks spread across many IPs would evade the per-IP rules.
- `TRUST_SIM_HEADERS` trusts client-supplied IP and label headers. That's only acceptable for local testing.
