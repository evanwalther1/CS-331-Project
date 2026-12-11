"""Central configuration. Every value can be overridden with an environment variable."""
import os


def _flag(name, default):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("AUTH_DB", os.path.join(BASE_DIR, "auth.db"))
SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32)

# Hashing
BCRYPT_ROUNDS = int(os.environ.get("BCRYPT_ROUNDS", "12"))

# Defenses (turn off with DEFENSES=off to measure the "before" case)
DEFENSES_ENABLED = _flag("DEFENSES", "on")
LOCKOUT_THRESHOLD = 5          # failed attempts on one account...
LOCKOUT_WINDOW = 10 * 60       # ...within 10 minutes...
LOCKOUT_DURATION = 15 * 60     # ...locks the account for 15 minutes (temporary, limits DoS risk)
RATE_LIMIT_PER_MIN = int(os.environ.get("RATE_LIMIT_PER_MIN", "20"))  # attempts per IP per minute

# Local testing only: lets scripts on one machine pretend to be many IPs and tag
# each request with its ground-truth label. Never enable this on a real deployment.
TRUST_SIM_HEADERS = _flag("TRUST_SIM_HEADERS", "on")

# Detection rules
BF_THRESHOLD = 10              # brute force: >=10 failures on one username...
BF_WINDOW = 5 * 60             # ...within 5 minutes
SPRAY_MIN_USERS = 5            # spraying: one IP fails on >=5 existing usernames...
SPRAY_WINDOW = 10 * 60         # ...within 10 minutes...
SPRAY_MAX_AVG_TRIES = 2.0      # ...with only one or two tries per account
STUFF_MIN_USERS = 10           # stuffing: one IP tries >=10 different usernames...
STUFF_WINDOW = 10 * 60
STUFF_MIN_NONEXISTENT = 0.5    # ...mostly (>=50%) ones that don't exist...
STUFF_MAX_AVG_TRIES = 1.5      # ...with about one try each
