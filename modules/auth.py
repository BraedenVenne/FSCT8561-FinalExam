import hashlib
import uuid
import pyotp
from datetime import datetime, timedelta


# True if the TOTP secret was just made on this run, so the server prints the setup link once
totp_secret_new = False


# Function to load the TOTP secret, or make a new one if there is no secret yet
def load_totp_secret():
    global totp_secret_new
    try:
        with open("totp_secret.txt", "r") as secret_file:
            secret = secret_file.read().strip()
    except FileNotFoundError:
        secret = ""
    if secret == "":
        secret = pyotp.random_base32()
        with open("totp_secret.txt", "w") as secret_file:
            secret_file.write(secret)
        totp_secret_new = True
    return secret


# Function for generating salted SHA-256 hash, as in Lab 8 Part A2
def hash_password(password):
    salt = uuid.uuid4().hex
    hashed = hashlib.sha256(salt.encode() + password.encode()).hexdigest()
    return hashed + ":" + salt


# Function for verifying if entered password matches stored password hash
def verify_password(password, stored_hash):
    hashed, salt = stored_hash.split(":")
    if hashed == hashlib.sha256(salt.encode() + password.encode()).hexdigest():
        return True
    else:
        return False


# Function for verifying TOTP code
def verify_otp(secret, otp):
    totp = pyotp.TOTP(secret)
    return totp.verify(otp)


# Lockout settings - a user is locked for 5 minutes after 3 failed attempts
LOCKOUT_MINUTES = 5
MAX_FAILED_ATTEMPTS = 3

# Track failed login attempts and lockouts per username
failed_logins = {}
locked_until = {}


# Check if a user is locked out right now
def is_locked_out(username):
    if username in locked_until:
        if datetime.now() < locked_until[username]:
            return True
        # Lockout expired, clear it and reset the count
        del locked_until[username]
        failed_logins[username] = 0
    return False


# How many minutes are left on a user's lockout
def lockout_minutes_left(username):
    if username in locked_until:
        remaining = locked_until[username] - datetime.now()
        minutes = int(remaining.total_seconds() // 60) + 1
        return minutes
    return 0


# How many failed login attempts a user has right now
def failed_login_count(username):
    return failed_logins.get(username, 0)


# Record a failed login attempt, lock the user if they hit the limit
def record_failed_login(username):
    count = failed_logins.get(username, 0) + 1
    failed_logins[username] = count
    if count >= MAX_FAILED_ATTEMPTS:
        locked_until[username] = datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)
        return True
    return False


# Clear the failed attempts after a successful login
def reset_failed_logins(username):
    failed_logins[username] = 0
    if username in locked_until:
        del locked_until[username]


# Function to get the authenticator setup link for a user
def get_provisioning_uri(username, secret):
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(
        name=username, issuer_name="FSCT8561-Final"
    )


# Mock user database
# Test user only, do not use in production
users = {
    "alice": {
        "password_hash": hash_password("Cyber123!"),
        "totp_secret": load_totp_secret(),
    }
}
