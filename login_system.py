import hashlib
import hmac
import os
import time
from datetime import datetime, timedelta

# In-memory user database simulating secure storage
# Structure: username -> { "hash": bytes, "salt": bytes, "failures": int, "lockout_until": float }
USERS_DB = {}

LOCKOUT_DURATION = 300  # 5 minutes in seconds
MAX_FAILED_ATTEMPTS = 3
LOG_FILE = "login_attempts.log"

def hash_password(password: str, salt: bytes) -> bytes:
    """Hashes a password using PBKDF2-HMAC with SHA-256."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=100_000
    )

def register_user(username: str, password: str):
    """Registers a new user with a secure salted password hash."""
    salt = os.urandom(16)
    pwd_hash = hash_password(password, salt)
    USERS_DB[username] = {
        "hash": pwd_hash,
        "salt": salt,
        "failures": 0,
        "lockout_until": 0.0
    }

def log_attempt(username: str, success: bool):
    """Logs each login attempt with timestamp, username, and outcome to a file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    status = "SUCCESS" if success else "FAILURE"
    log_entry = f"[{timestamp}] User: '{username}' | Status: {status}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_entry)

def authenticate_user(username: str, password: str):
    """Authenticates user, manages 3-attempt lockout, and prevents enumeration."""
    current_time = time.time()
    generic_error = "Invalid username or password."

    # Check if user exists
    if username not in USERS_DB:
        # Log failure for unknown username (helps trace reconnaissance without leaking existence)
        log_attempt(username, success=False)
        print(f"\nError: {generic_error}")
        return

    user = USERS_DB[username]

    # Check if account is currently locked out
    if user["lockout_until"] > current_time:
        remaining_seconds = int(user["lockout_until"] - current_time)
        remaining_minutes = max(1, remaining_seconds // 60)
        print(f"\nAccount is temporarily locked due to repeated failed attempts.")
        print(f"Please try again in approximately {remaining_minutes} minute(s) ({remaining_seconds} seconds).")
        log_attempt(username, success=False)
        return

    # If lockout expired, reset failure counter
    if user["lockout_until"] != 0 and current_time >= user["lockout_until"]:
        user["failures"] = 0
        user["lockout_until"] = 0.0

    # Verify password securely using constant-time comparison
    input_hash = hash_password(password, user["salt"])
    is_password_valid = hmac.compare_digest(input_hash, user["hash"])

    if is_password_valid:
        # Reset counter on successful login
        user["failures"] = 0
        user["lockout_until"] = 0.0
        log_attempt(username, success=True)
        print(f"\nLogin successful! Welcome back, {username}.")
    else:
        # Increment failed attempts
        user["failures"] += 1
        log_attempt(username, success=False)
        
        remaining_tries = MAX_FAILED_ATTEMPTS - user["failures"]
        
        if user["failures"] >= MAX_FAILED_ATTEMPTS:
            user["lockout_until"] = current_time + LOCKOUT_DURATION
            print(f"\nToo many failed login attempts. Account locked for 5 minutes.")
        else:
            print(f"\nError: {generic_error} ({remaining_tries} attempt(s) remaining before lockout).")

def main():
    # Pre-register a demo user for testing
    register_user("student_admin", "SecurePass#2026")
    
    print("--- Secure Login Attempt Control System ---")
    print("Demo account pre-registered: username='student_admin', password='SecurePass#2026'\n")

    while True:
        print("\n1. Attempt Login")
        print("2. Exit")
        choice = input("Select an option (1 or 2): ").strip()
        
        if choice == "1":
            username = input("Enter username: ").strip()
            password = input("Enter password: ").strip()
            authenticate_user(username, password)
        elif choice == "2":
            print("Exiting. Stay secure!")
            break
        else:
            print("Invalid choice. Please select 1 or 2.")

if __name__ == "__main__":
    main()
