import csv
import os
from datetime import datetime
import redis
import bcrypt
import getpass


# --- Redis connection config (Cloud-ready) ---
REDIS_HOST = os.getenv(
    'REDIS_HOST', 'redis-14655.c99.us-east-1-4.ec2.redns.redis-cloud.com')
REDIS_PORT = int(os.getenv('REDIS_PORT', '14655'))
REDIS_DB = int(os.getenv('REDIS_DB', '0'))
REDIS_USERNAME = os.getenv('REDIS_USERNAME', 'default')
REDIS_PASSWORD = os.getenv(
    'REDIS_PASSWORD', '0XzYKARXN1jY6RDJsTjapidMlIZfiJvb')


def get_redis_client():
    return redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        db=REDIS_DB,
        username=REDIS_USERNAME,
        password=REDIS_PASSWORD,
        decode_responses=True,
    )


SECURITY_QUESTIONS = [
    "What is your first pet’s name?",
    "What is your mother’s maiden name?",
    "What was the name of your first school?",
    "In what city were you born?",
    "What is your favorite book?",
    "What is the model of your first car?",
]


def user_key(login: str) -> str:
    return f"user:{login.strip().lower()}"


def hash_secret(plaintext: str) -> str:
    if isinstance(plaintext, str):
        plaintext = plaintext.strip().encode("utf-8")
    return bcrypt.hashpw(plaintext, bcrypt.gensalt(rounds=12)).decode("utf-8")


def check_secret(plaintext: str, hashed: str) -> bool:
    if not hashed:
        return False
    if isinstance(plaintext, str):
        plaintext = plaintext.strip().encode("utf-8")
    return bcrypt.checkpw(plaintext, hashed.encode("utf-8"))


def ensure_secq_pool_exists(r: redis.Redis):
    if r.scard("secq:pool") == 0:
        r.sadd("secq:pool", *SECURITY_QUESTIONS)


# -------- Input helpers --------

def prompt_login_name() -> str:
    while True:
        login = input("Login (email): ").strip()
        if login:
            return login
        print("Login cannot be empty.")


def prompt_first_name() -> str:
    while True:
        first = input("First name: ").strip()
        if first:
            return first
        print("First name cannot be empty.")


def prompt_password(confirm: bool = True) -> str:
    while True:
        pw1 = getpass.getpass("Password: ").strip()
        if len(pw1) < 8:
            print("Password must be at least 8 characters.")
            continue
        if not confirm:
            return pw1
        pw2 = getpass.getpass("Confirm password: ").strip()
        if pw1 == pw2:
            return pw1
        print("Passwords did not match.")


def prompt_nonempty(label: str) -> str:
    while True:
        val = input(f"{label}: ").strip()
        if val:
            return val
        print(f"{label} cannot be empty.")


def load_csv(r: redis.Redis, path: str, overwrite: bool = False):
    """
    Load users from a CSV into Redis.

    CSV header must be exactly these columns (order can vary):
      login, first_name, password, security_question, security_answer

    - Hashes passwords and security answers using bcrypt before storing.
    - If security_question is blank, assigns a random question from secq:pool.
    - Skips existing users unless overwrite=True.
    - Returns a stats dict with counts and reasons.
    """
    ensure_secq_pool_exists(r)

    if not os.path.exists(path):
        raise SystemExit(f"CSV not found: {path}")

    # Helper: very light email sanity check (not a full RFC parser)
    def looks_like_email(s: str) -> bool:
        s = (s or "").strip()
        return "@" in s and "." in s.split("@")[-1]

    required = {"login", "first_name", "password",
                "security_question", "security_answer"}

    added = 0
    skipped = 0
    overwritten = 0
    errors = 0

    reasons = {
        "missing_required": 0,
        "bad_email": 0,
        "short_password": 0,
        "exists": 0,
        "exception": 0,
    }

    # Collect row-level error messages for user feedback
    row_errors = []

    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise SystemExit(
                "CSV appears to be empty or missing a header row.")
        if set(reader.fieldnames) != required:
            raise SystemExit(
                "CSV header must be exactly: " + ", ".join(sorted(required))
            )

        # Row numbers for better error messages (header is row 1)
        row_num = 1
        for row in reader:
            row_num += 1
            try:
                login = (row.get("login") or "").strip().lower()
                first = (row.get("first_name") or "").strip()
                pw = (row.get("password") or "").strip()
                q = (row.get("security_question") or "").strip()
                a = (row.get("security_answer") or "").strip()

                # Basic required-field validation
                if not login or not first or not pw or not a:
                    skipped += 1
                    reasons["missing_required"] += 1
                    row_errors.append(
                        f"Row {row_num}: missing one of required fields (login/first_name/password/security_answer)")
                    continue

                # Email sanity check
                if not looks_like_email(login):
                    skipped += 1
                    reasons["bad_email"] += 1
                    row_errors.append(
                        f"Row {row_num}: login does not look like an email ('{login}')")
                    continue

                # Password policy (align with interactive flow: min 8 chars)
                if len(pw) < 8:
                    skipped += 1
                    reasons["short_password"] += 1
                    row_errors.append(
                        f"Row {row_num}: password too short (<8 characters)")
                    continue

                k = user_key(login)
                exists = r.exists(k) == 1

                if exists and not overwrite:
                    skipped += 1
                    reasons["exists"] += 1
                    row_errors.append(
                        f"Row {row_num}: user already exists -> skipped (login={login})")
                    continue

                # Auto-assign question if blank
                if not q:
                    q = r.srandmember("secq:pool")

                # Upsert the user
                mapping = {
                    "first_name": first,
                    "pass_hash": hash_secret(pw),
                    "secq": q,
                    "seca_hash": hash_secret(a),
                    "created_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                }
                r.hset(k, mapping=mapping)

                if exists and overwrite:
                    overwritten += 1
                else:
                    added += 1

            except Exception as e:
                errors += 1
                reasons["exception"] += 1
                row_errors.append(
                    f"Row {row_num}: exception -> {type(e).__name__}: {e}")
                continue

    # Summary printout
    print("Seed summary:")
    print(f"  Added:       {added}")
    print(f"  Overwritten: {overwritten}")
    print(f"  Skipped:     {skipped}")
    print(f"  Errors:      {errors}")

    if skipped or errors:
        print("  Details:")
        for k, v in reasons.items():
            if v:
                print(f"    - {k}: {v}")
        # Show first few row-level messages to help debug
        for msg in row_errors[:10]:
            print(f"    * {msg}")
        if len(row_errors) > 10:
            print(f"    * ... and {len(row_errors) - 10} more")

    return {
        "added": added,
        "overwritten": overwritten,
        "skipped": skipped,
        "errors": errors,
        "reasons": reasons,
    }


# -------- Core CLI flows --------

def create_account(r: redis.Redis):
    print("\n== Create Account ==")
    ensure_secq_pool_exists(r)
    login = prompt_login_name()
    k = user_key(login)
    if r.exists(k):
        print("An account with that login already exists.\n")
        return
    first = prompt_first_name()
    pw = prompt_password(confirm=True)
    # pick random question
    q = r.srandmember("secq:pool")
    print(f"Your security question is:\n  {q}")
    a = prompt_nonempty("Your answer")
    r.hset(k, mapping={
        "first_name": first,
        "pass_hash": hash_secret(pw),
        "secq": q,
        "seca_hash": hash_secret(a),
        "created_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
    })
    print("Account created successfully!\n")


def login_flow(r: redis.Redis):
    print("\n== Login ==")
    login = prompt_login_name()
    k = user_key(login)
    if not r.exists(k):
        print("No account with that login.\n")
        return
    pw = getpass.getpass("Password: ").strip()
    stored = r.hget(k, "pass_hash")
    if check_secret(pw, stored):
        first = r.hget(k, "first_name") or ""
        print(f"Login successful. Welcome, {first}!\n")
    else:
        print("Incorrect password.\n")


def forgot_password(r: redis.Redis):
    print("\n== Forgot Password ==")
    login = prompt_login_name()
    k = user_key(login)
    if not r.exists(k):
        print("No account with that login.\n")
        return
    q = r.hget(k, "secq")
    print(f"Security question:\n  {q}")
    a = prompt_nonempty("Your answer")
    stored_a = r.hget(k, "seca_hash")
    if not check_secret(a, stored_a):
        print("Security answer incorrect.\n")
        return
    print("Answer verified. Set a new password.")
    new_pw = prompt_password(confirm=True)
    r.hset(k, "pass_hash", hash_secret(new_pw))
    print("Password changed successfully! You can now log in.\n")

# -------- Menu --------


def main_menu(r: redis.Redis):
    while True:
        print("=== Find a Campsite: Login POC ===")
        print("[1] Create Account")
        print("[2] Login")
        print("[3] Forgot Password")
        print("[4] Exit")
        choice = input("Choose an option: ").strip()
        if choice == "1":
            create_account(r)
        elif choice == "2":
            login_flow(r)
        elif choice == "3":
            forgot_password(r)
        elif choice == "4":
            print("Goodbye.")
            import sys as _sys
            _sys.exit(1)
        else:
            print("Invalid choice. Try again.\n")


if __name__ == "__main__":
    import sys

    r = get_redis_client()

    # Optional seeding via CSV passed as first arg
    csv_path = None
    overwrite_flag = False
    if len(sys.argv) >= 2 and sys.argv[1].lower().endswith(".csv"):
        csv_path = sys.argv[1]
        overwrite_flag = "--overwrite" in sys.argv[2:]
        load_csv(r, csv_path, overwrite=overwrite_flag)

    # Start interactive menu
    main_menu(r)
