# Login Attempt Control System

A secure Python login utility implementing salted password hashing, timing-attack resistant comparison, account lockout protection after consecutive failures, and audit logging.

## Security Controls & Rules
1. **Salted Password Hashing:** Passwords are never stored in plain text. They are hashed using `hashlib.pbkdf2_hmac` (SHA-256 with 100,000 iterations and a unique 16-byte random salt per user).
2. **Timing-Attack Resistance:** Hashes are compared securely using `hmac.compare_digest` to prevent side-channel timing attacks.
3. **Account Lockout Policy:** Allows up to 3 wrong attempts. Upon the 3rd failure, the account is locked for 5 minutes (`300 seconds`), with clear feedback showing the remaining lock duration.
4. **Counter Reset:** Successful login immediately resets the failure counter and clears any active lock state.
5. **Anti-Enumeration Protection:** Returns the exact same error message (`"Invalid username or password."`) whether the username does not exist or the password is incorrect, preventing attackers from harvesting valid usernames.
6. **Audit Logging:** Every attempt (success or failure) is recorded with a timestamp in `login_attempts.log`.

## How to Run
1. Ensure Python 3 is installed.
2. Run the script:
   ```bash
   python login_system.py
