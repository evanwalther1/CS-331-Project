
"""Create 50 synthetic accounts for localhost tests; never use real credentials."""
from app import setup, create_user

setup()

created = 0

for i in range(1, 51):
    created += create_user(f"testuser{i}", "DemoPass123!")

print(
    f"Created {created} new test accounts. "
    "All testuser1..50 use DemoPass123! for class testing only."
)
