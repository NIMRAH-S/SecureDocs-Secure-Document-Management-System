import secrets
from getpass import getpass
from app import db, password, audit

pw = getpass("Enter new admin password: ")

if len(pw) < 12:
    raise SystemExit("Password must contain at least 12 characters.")

if pw != getpass("Confirm new password: "):
    raise SystemExit("Passwords do not match.")

salt = secrets.token_hex(16)

with db() as c:
    result = c.execute(
        "UPDATE users SET salt=?, hash=? WHERE name=? AND role=?",
        (salt, password(pw, salt), "admin", "admin")
    )

    if result.rowcount != 1:
        raise SystemExit("Administrator account not found.")

    c.execute("DELETE FROM sessions WHERE user=?", ("admin",))

audit("admin", "password_reset", "admin", "success")

print("Administrator password reset successfully!")
