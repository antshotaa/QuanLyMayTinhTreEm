from pydantic import BaseModel
import hashlib
import hmac
import os
from server.database import get_connection
import sqlite3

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
        return False
    hashed_pass = out["password"]
    if verify_password(request.password,hashed_pass):
        return True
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