from pydantic import BaseModel
import hashlib
import hmac
import os
from server.database import get_connection
import sqlite3
import secrets
from datetime import datetime, timedelta, timezone
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

class LoginRequest(BaseModel):
    username: str
    password: str

def hash_password(plain_password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{dk.hex()}"

def verify_password(plain_password: str, stored_hash: str) -> bool:
    salt_hex, dk_hex = stored_hash.split(":", 1)
    salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 100_000)
    return hmac.compare_digest(dk.hex(), dk_hex)

def login(request: LoginRequest):
    with get_connection() as conn:
        out = conn.execute(
            """
            SELECT * FROM users WHERE username = ?
            """,
            (
                request.username,
            )
        ).fetchone()

    if out is None:
        return None
    
    hashed_pass = out["password"]
    if verify_password(request.password,hashed_pass):
        return out["id"]
    
    return False

def register(data: LoginRequest):
    hashed = hash_password(data.password)
    try:
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password)
                VALUES (?, ?)
                """,
                (data.username, hashed),
            )
        return True
    except sqlite3.IntegrityError:
        return False

def create_token(user_id: int):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO auth_tokens (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
            """,
            (user_id, token_hash, expires_at)
        )

    return token


def verify_token(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM auth_tokens
            WHERE token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

    if row is None:
        return None

    expires_at = datetime.fromisoformat(row["expires_at"])

    if datetime.now(timezone.utc) >= expires_at:
        return None

    return row["user_id"]

bearer = HTTPBearer(auto_error=False)

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer)
):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Missing token")

    user_id = verify_token(credentials.credentials)

    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid token")

    return user_id