# Experiment results: defenses OFF vs ON

bcrypt cost 10; lockout 5 fails/10 min -> 15 min; rate limit per IP per minute; 50 synthetic accounts + normal traffic with typos.

## Effect of defenses on each attack

| Attack | Defenses | Attempts | Passwords actually checked | Blocked | Accounts cracked | Effective guesses/s |
|---|---|---|---|---|---|---|
| brute_force | off | 30 | 30 | 0 | 1 | 3.81 |
| brute_force | on | 50 | 5 | 45 | 0 | 1.34 |
| spraying | off | 99 | 99 | 0 | 2 | 3.48 |
| spraying | on | 99 | 19 | 80 | 1 | 2.26 |
| stuffing | off | 40 | 40 | 0 | 3 | 4.73 |
| stuffing | on | 40 | 20 | 20 | 2 | 4.0 |

## Detection quality

| Attack | Defenses | Detected | Alerts | Precision |
|---|---|---|---|---|
| brute_force | off | yes | 1 | 1.0 |
| brute_force | on | yes | 1 | 1.0 |
| spraying | off | yes | 1 | 1.0 |
| spraying | on | yes | 1 | 1.0 |
| stuffing | off | yes | 1 | 1.0 |
| stuffing | on | yes | 1 | 1.0 |

## False positives / availability cost

| Defenses | Mislabeled alerts | Legit users blocked | Legit attempts blocked |
|---|---|---|---|
| off | 0 | 0 / 50 | 0 |
| on | 0 | 1 / 50 | 2 |

## Login latency (server-side, ms)

| Result | Defenses | n | avg | max |
|---|---|---|---|---|
| fail_bad_password | off | 145 | 173.4 | 352.1 |
| fail_no_user | off | 28 | 173.7 | 212.2 |
| success | off | 106 | 173.9 | 460.4 |
| blocked_lockout | on | 18 | 9.1 | 11.2 |
| blocked_ratelimit | on | 129 | 10.8 | 105.0 |
| fail_bad_password | on | 37 | 167.8 | 192.4 |
| fail_no_user | on | 13 | 175.2 | 203.7 |
| success | on | 102 | 168.9 | 272.2 |
