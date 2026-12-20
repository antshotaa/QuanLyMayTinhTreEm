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
    
    return None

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

def insert_token(conn, user_id: int, token_type: str, lifetime: timedelta, device_id: str | None = None):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = (datetime.now(timezone.utc) + lifetime).isoformat()

    conn.execute(
        """
        INSERT INTO auth_tokens (user_id, token_hash, expires_at, device_id, token_type)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, token_hash, expires_at, device_id, token_type),
    )
    return token


def create_token(user_id: int):
    with get_connection() as conn:
        return insert_token(
            conn=conn,
            user_id=user_id,
            token_type="parent_access",
            lifetime=timedelta(minutes=15),
        )

def create_agent_token(conn, parent_id: int, device_id: str):
    # tạo cặp token agent trong cùng transaction enroll
    access_token = insert_token(
        conn,
        user_id=parent_id,
        token_type="agent_access",
        lifetime=timedelta(minutes=15),
        device_id=device_id,
    )
    return access_token

def create_refresh_token(conn, parent_id: int, device_id: str):
    refresh_token = insert_token(
        conn,
        user_id=parent_id,
        token_type="agent_refresh",
        lifetime=timedelta(days=30),
        device_id=device_id,
    )
    return refresh_token

def create_expired_token(conn, parent_id: int, device_id: str):
    expired_token = insert_token(
        conn,
        user_id=parent_id,
        token_type="parent_access",
        lifetime=timedelta(days=-1),
        device_id=device_id,
    )
    return expired_token

def revoke_token(token: str):
    now = datetime.now(timezone.utc).isoformat()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with get_connection() as conn:
        check = conn.execute(
            """
            UPDATE auth_tokens
            SET revoked_at = ?
            WHERE token_hash = ?
            AND revoked_at IS NULL
            """,
            (now,token_hash)
        )
    return check.rowcount > 0


def verify_token(token: str, type: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM auth_tokens
            WHERE token_hash = ?
              AND revoked_at IS NULL
            """,
            (token_hash,)
        ).fetchone()

    if row is None:
        return None

    expires_at = datetime.fromisoformat(row["expires_at"])
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if datetime.now(timezone.utc) >= expires_at:
        return None

    if (row["token_type"] != type):
        return None
    
    return {
        "user_id": row["user_id"],
        "device_id": row["device_id"],
    }

bearer = HTTPBearer(auto_error=False)

def get_current_parent(
    credentials: HTTPAuthorizationCredentials = Depends(bearer)
):
    if credentials is None:
        raise HTTPException(401, "Missing token")

    payload = verify_token(
        credentials.credentials,
        "parent_access"
    )

    if payload is None:
        raise HTTPException(401, "Invalid parent token")

    return payload["user_id"]


def get_current_agent(
    credentials: HTTPAuthorizationCredentials = Depends(bearer)
):
    if credentials is None:
        raise HTTPException(401, "Missing token")

    payload = verify_token(
        credentials.credentials,
        "agent_access"
    )

    if payload is None:
        raise HTTPException(401, "Invalid agent token")

    return payload


def refresh_agent_tokens(refresh_token: str) -> dict | None:
    """Validate an agent refresh token, rotate it, and issue a new token pair."""
    payload = verify_token(refresh_token, "agent_refresh")
    if payload is None or not payload["device_id"]:
        return None

    now = datetime.now(timezone.utc).isoformat()
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            UPDATE auth_tokens
            SET revoked_at = ?
            WHERE token_hash = ?
              AND revoked_at IS NULL
            """,
            (now, token_hash),
        )
        new_access = create_agent_token(
            conn, parent_id=payload["user_id"], device_id=payload["device_id"]
        )
        new_refresh = create_refresh_token(
            conn, parent_id=payload["user_id"], device_id=payload["device_id"]
        )

    return {
        "device_id": payload["device_id"],
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer",
    }