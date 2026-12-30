
import os
import sqlite3
import time
import secrets
import pyotp
import jwt

from datetime import datetime, timedelta, timezone
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from pydantic import BaseModel, Field
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)


# ============================================================
# CONFIGURATION
# ============================================================

app = FastAPI(
    title="SentinelAuth",
    description="Intelligent Login Security & Threat Detection",
    version="1.2.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_PATH = os.path.join(BASE_DIR, "sentinelauth.db")
SECRET_FILE = os.path.join(BASE_DIR, "sentinel_jwt_secret.key")

if os.environ.get("SENTINEL_SECRET"):
    SECRET_KEY = os.environ["SENTINEL_SECRET"]
else:
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r") as f:
            SECRET_KEY = f.read().strip()
    else:
        SECRET_KEY = secrets.token_urlsafe(48)

        with open(SECRET_FILE, "w") as f:
            f.write(SECRET_KEY)

        print("Created persistent SentinelAuth JWT secret.")

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRY = 30
MFA_CHALLENGE_EXPIRY = 5

MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 900

security = HTTPBearer(auto_error=False)

password_hasher = PasswordHasher()


# ============================================================
# DATABASE
# ============================================================

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def init_db():
    with get_db() as db:

        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            mfa_secret TEXT,
            mfa_enabled INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            event_type TEXT NOT NULL,
            ip_address TEXT,
            risk_score INTEGER,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """)

        db.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            failed_count INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0,
            PRIMARY KEY (username, ip_address)
        )
        """)

        db.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_id
        ON events(id)
        """)


init_db()


# ============================================================
# SECURITY EVENT LOGGING
# ============================================================

def log_event(username, event_type, ip, risk, details):
    with get_db() as db:
        db.execute("""
        INSERT INTO events
        (username, event_type, ip_address, risk_score, details)
        VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            event_type,
            ip,
            risk,
            details
        ))


# ============================================================
# REQUEST MODELS
# ============================================================

class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=128)


class MFARequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)
    challenge_token: str | None = None


# ============================================================
# AUTHENTICATION HELPERS
# ============================================================

def create_token(
    user_id,
    username,
    purpose="access",
    expiry_minutes=None
):
    if expiry_minutes is None:
        expiry_minutes = ACCESS_TOKEN_EXPIRY

    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "username": username,
        "purpose": purpose,
        "exp": now + timedelta(minutes=expiry_minutes),
        "iat": now
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def decode_token(token):
    try:
        return jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

    except jwt.PyJWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    if not credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication token required"
        )

    payload = decode_token(credentials.credentials)

    if payload.get("purpose") != "access":
        raise HTTPException(
            status_code=401,
            detail="Access token required"
        )

    return payload


def get_client_ip(request: Request):
    if request.client:
        return request.client.host

    return "unknown"


# ============================================================
# PERSISTENT BRUTE FORCE PROTECTION
# ============================================================

def is_locked(username, ip):
    normalized_username = username.lower().strip()
    now = time.time()

    with get_db() as db:

        record = db.execute("""
            SELECT failed_count, locked_until
            FROM login_attempts
            WHERE username = ? AND ip_address = ?
        """, (
            normalized_username,
            ip
        )).fetchone()

        if not record:
            return False

        if record["locked_until"] > now:
            return True

        # Reset expired lockout.
        if record["locked_until"] > 0:
            db.execute("""
                UPDATE login_attempts
                SET failed_count = 0,
                    locked_until = 0
                WHERE username = ? AND ip_address = ?
            """, (
                normalized_username,
                ip
            ))

    return False


def failed_login(username, ip):
    normalized_username = username.lower().strip()
    now = time.time()
    locked = False

    # First complete the database update.
    # Do not call log_event while this connection is open.
    with get_db() as db:

        record = db.execute("""
            SELECT failed_count, locked_until
            FROM login_attempts
            WHERE username = ? AND ip_address = ?
        """, (
            normalized_username,
            ip
        )).fetchone()

        if record and record["locked_until"] > now:
            return True

        if not record:
            count = 1
            locked_until = 0

            db.execute("""
                INSERT INTO login_attempts
                (username, ip_address, failed_count, locked_until)
                VALUES (?, ?, ?, ?)
            """, (
                normalized_username,
                ip,
                count,
                locked_until
            ))

        else:
            # Start fresh after expired lockout.
            if record["locked_until"] > 0:
                count = 1
            else:
                count = record["failed_count"] + 1

            locked_until = 0

            if count >= MAX_ATTEMPTS:
                locked_until = now + LOCKOUT_SECONDS
                locked = True

            db.execute("""
                UPDATE login_attempts
                SET failed_count = ?,
                    locked_until = ?
                WHERE username = ? AND ip_address = ?
            """, (
                count,
                locked_until,
                normalized_username,
                ip
            ))

        if count >= MAX_ATTEMPTS:
            locked_until = now + LOCKOUT_SECONDS
            locked = True

            db.execute("""
                UPDATE login_attempts
                SET locked_until = ?
                WHERE username = ? AND ip_address = ?
            """, (
                locked_until,
                normalized_username,
                ip
            ))

    # Database transaction has completed here.
    # Event logging opens a separate connection safely.
    if locked:
        log_event(
            username,
            "LOCKOUT_TRIGGERED",
            ip,
            90,
            "Five failed login attempts. "
            "Account temporarily locked for 15 minutes."
        )

    return locked


def successful_login(username, ip):
    normalized_username = username.lower().strip()

    with get_db() as db:
        db.execute("""
            DELETE FROM login_attempts
            WHERE username = ? AND ip_address = ?
        """, (
            normalized_username,
            ip
        ))


# ============================================================
# REGISTER
# ============================================================

@app.post("/register")
def register(data: RegisterRequest, request: Request):

    username = data.username.strip()

    if not username:
        raise HTTPException(
            status_code=400,
            detail="Username required"
        )

    password_hash = password_hasher.hash(data.password)

    try:
        with get_db() as db:
            db.execute("""
                INSERT INTO users
                (username, password_hash)
                VALUES (?, ?)
            """, (
                username,
                password_hash
            ))

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Username already exists"
        )

    log_event(
        username,
        "REGISTER",
        get_client_ip(request),
        0,
        "New account created"
    )

    return {
        "message": "Registration successful"
    }


# ============================================================
# LOGIN
# ============================================================

@app.post("/login")
def login(data: LoginRequest, request: Request):

    ip = get_client_ip(request)
    username = data.username.strip()

    # Check lockout before password verification.
    if is_locked(username, ip):

        log_event(
            username,
            "LOGIN_BLOCKED",
            ip,
            90,
            "Login blocked during active brute-force lockout"
        )

        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. "
                   "Login locked for 15 minutes."
        )

    with get_db() as db:
        user = db.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (
            username,
        )).fetchone()

    valid = False

    if user:
        try:
            valid = password_hasher.verify(
                user["password_hash"],
                data.password
            )

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError
        ):
            valid = False

    if not valid:

        locked = failed_login(username, ip)

        log_event(
            username,
            "LOGIN_FAILED",
            ip,
            75,
            "Invalid credentials"
        )

        if locked:
            raise HTTPException(
                status_code=429,
                detail="Too many failed attempts. "
                       "Login locked for 15 minutes."
            )

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    # Successful password resets failure counter.
    successful_login(username, ip)

    # MFA challenge.
    if user["mfa_enabled"]:

        challenge = create_token(
            user["id"],
            username,
            purpose="mfa_challenge",
            expiry_minutes=MFA_CHALLENGE_EXPIRY
        )

        log_event(
            username,
            "MFA_CHALLENGE",
            ip,
            20,
            "Password accepted; MFA required"
        )

        return {
            "mfa_required": True,
            "challenge_token": challenge
        }

    # Login without MFA.
    token = create_token(
        user["id"],
        username,
        purpose="access"
    )

    log_event(
        username,
        "LOGIN_SUCCESS",
        ip,
        0,
        "Authenticated successfully"
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }


# ============================================================
# MFA SETUP
# ============================================================

@app.post("/mfa/setup")
def setup_mfa(user=Depends(get_current_user)):

    with get_db() as db:

        record = db.execute("""
            SELECT mfa_enabled
            FROM users
            WHERE id = ?
        """, (
            int(user["sub"]),
        )).fetchone()

        if not record:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        if record["mfa_enabled"]:
            raise HTTPException(
                status_code=400,
                detail="MFA is already enabled"
            )

        secret = pyotp.random_base32()

        db.execute("""
            UPDATE users
            SET mfa_secret = ?
            WHERE id = ?
        """, (
            secret,
            int(user["sub"])
        ))

    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user["username"],
        issuer_name="SentinelAuth"
    )

    return {
        "secret": secret,
        "provisioning_uri": uri,
        "message": "Add this account to your authenticator app"
    }


# ============================================================
# MFA ACTIVATION
# ============================================================

@app.post("/mfa/activate")
def activate_mfa(
    data: MFARequest,
    user=Depends(get_current_user)
):

    with get_db() as db:

        record = db.execute("""
            SELECT mfa_secret, mfa_enabled
            FROM users
            WHERE id = ?
        """, (
            int(user["sub"]),
        )).fetchone()

        if not record:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        if record["mfa_enabled"]:
            raise HTTPException(
                status_code=400,
                detail="MFA already activated"
            )

        if not record["mfa_secret"]:
            raise HTTPException(
                status_code=400,
                detail="Run MFA setup first"
            )

        totp = pyotp.TOTP(record["mfa_secret"])

        if not totp.verify(data.code, valid_window=1):

            log_event(
                user["username"],
                "MFA_ACTIVATION_FAILED",
                "local",
                80,
                "Invalid code during MFA activation"
            )

            raise HTTPException(
                status_code=401,
                detail="Invalid MFA code"
            )

        db.execute("""
            UPDATE users
            SET mfa_enabled = 1
            WHERE id = ?
        """, (
            int(user["sub"]),
        ))

    log_event(
        user["username"],
        "MFA_ENABLED",
        "local",
        0,
        "Multi-factor authentication activated"
    )

    return {
        "message": "MFA activated successfully"
    }


# ============================================================
# MFA LOGIN VERIFICATION
# ============================================================

@app.post("/login/mfa")
def verify_login_mfa(
    data: MFARequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(security)
):

    challenge_token = data.challenge_token

    if not challenge_token and credentials:
        challenge_token = credentials.credentials

    if not challenge_token:
        raise HTTPException(
            status_code=401,
            detail="MFA challenge token required. "
                   "Login with username and password first."
        )

    payload = decode_token(challenge_token)

    if payload.get("purpose") != "mfa_challenge":
        raise HTTPException(
            status_code=401,
            detail="MFA challenge token required"
        )

    with get_db() as db:
        user = db.execute("""
            SELECT *
            FROM users
            WHERE id = ?
        """, (
            int(payload["sub"]),
        )).fetchone()

    if not user or not user["mfa_enabled"]:
        raise HTTPException(
            status_code=401,
            detail="MFA not configured"
        )

    totp = pyotp.TOTP(user["mfa_secret"])

    if not totp.verify(data.code, valid_window=1):

        log_event(
            user["username"],
            "MFA_FAILED",
            "local",
            80,
            "Invalid MFA code"
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid MFA code"
        )

    token = create_token(
        user["id"],
        user["username"],
        purpose="access"
    )

    log_event(
        user["username"],
        "LOGIN_SUCCESS_MFA",
        "local",
        0,
        "MFA authentication completed"
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }


# ============================================================
# SECURITY DASHBOARD
# ============================================================

@app.get("/dashboard")
def dashboard(user=Depends(get_current_user)):

    with get_db() as db:

        total = db.execute("""
            SELECT COUNT(*)
            FROM events
        """).fetchone()[0]

        failed = db.execute("""
            SELECT COUNT(*)
            FROM events
            WHERE event_type = 'LOGIN_FAILED'
        """).fetchone()[0]

        suspicious = db.execute("""
            SELECT COUNT(*)
            FROM events
            WHERE risk_score >= 70
        """).fetchone()[0]

        active_users = db.execute("""
            SELECT COUNT(*)
            FROM users
        """).fetchone()[0]

        recent = db.execute("""
            SELECT username,
                   event_type,
                   ip_address,
                   risk_score,
                   details,
                   created_at
            FROM events
            ORDER BY id DESC
            LIMIT 20
        """).fetchall()

    security_score = max(
        0,
        min(100, 100 - min(suspicious * 2, 100))
    )

    return {
        "total_events": total,
        "failed_logins": failed,
        "high_risk_events": suspicious,
        "active_users": active_users,
        "security_score": security_score,
        "blocked_threats": suspicious,
        "recent_events": [dict(row) for row in recent]
    }


# ============================================================
# SECURITY EVENTS
# ============================================================

@app.get("/events")
def get_events(user=Depends(get_current_user)):

    with get_db() as db:

        rows = db.execute("""
            SELECT id,
                   username,
                   event_type,
                   ip_address,
                   risk_score,
                   details,
                   created_at
            FROM events
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return [dict(row) for row in rows]


# ============================================================
# ROOT
# ============================================================

@app.get("/")
def root():

    return {
        "project": "SentinelAuth",
        "version": "1.2.0",
        "status": "running",
        "security": "JWT, Argon2, TOTP, Persistent Brute-force Protection"
    }


@app.get("/health")
def health():

    return {
        "status": "healthy",
        "security": "online"
    }
