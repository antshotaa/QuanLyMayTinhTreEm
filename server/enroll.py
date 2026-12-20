import secrets
import string
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel, Field
from server.database import get_connection
from fastapi import HTTPException
from server.auth import create_agent_token, create_refresh_token
from server.policy import sign_policy_data
import sqlite3
import uuid

class PairingCodeResponse(BaseModel):
    pairing_code: str
    expires_at: str


class EnrollRequest(BaseModel):
    pairing_code: str = Field(min_length=8, max_length=8)
    device_fingerprint: str = Field(min_length=16, max_length=128)


class EnrollResponse(BaseModel):
    device_id: str
    child_id: str = ""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    status: str = "enrolled"

def create_pairing_code(parent_id: int, child_id: str):
    characters = string.ascii_uppercase + string.digits
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=10)).isoformat()

    with get_connection() as conn:
        # kiểm tra xem trẻ có thuộc phụ huynh không
        child = conn.execute(
            """
            SELECT child_id FROM children
            WHERE child_id = ? AND parent_id = ?
            """,
            (child_id, parent_id)
        ).fetchone()

        if child is None:
            return None
        # xóa mã hết hạn
        conn.execute(
            "DELETE FROM pairing_codes WHERE used = 1 OR expires_at <= ?",
            (now.isoformat(),),
        )
        for _ in range(10):
            # random mã ghép đôi
            code = "".join(secrets.choice(characters) for _ in range(8))
            try:
                conn.execute(
                    """
                    INSERT INTO pairing_codes (code, parent_id, child_id, expires_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (code, parent_id, child_id, expires_at),
                )
                return PairingCodeResponse(pairing_code=code, expires_at=expires_at)
            except sqlite3.IntegrityError:
                continue
        
    raise HTTPException(status_code=500, detail="Could not generate a unique pairing code")


def enroll(request: EnrollRequest) -> EnrollResponse:
    code = request.pairing_code.strip().upper()
    fingerprint = request.device_fingerprint.strip().lower()

    if len(code) != 8 or not fingerprint:
        raise HTTPException(status_code=400, detail="Invalid pairing code or device fingerprint")

    now = datetime.now(timezone.utc)
    now_text = now.isoformat()
        
    try:
        with get_connection() as conn:
            # khóa transaction để hai request không thể dùng cùng một mã đồng thời.
            conn.execute("BEGIN IMMEDIATE")

            pairing = conn.execute(
                """
                SELECT parent_id, child_id, expires_at, used
                FROM pairing_codes
                WHERE code = ?
                """,
                (code,),
            ).fetchone()

            if pairing is None or pairing["used"]:
                raise HTTPException(status_code=400, detail="Invalid or already used pairing code")

            expires_at = datetime.fromisoformat(pairing["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if now >= expires_at:
                raise HTTPException(status_code=400, detail="Pairing code has expired")

            parent_id = pairing["parent_id"]
            child_id = pairing["child_id"]

            existing = conn.execute(
                """
                SELECT device_id, child_id
                FROM devices
                WHERE device_fingerprint = ?
                """,
                (fingerprint,)
            ).fetchone()
    
            if existing is not None:
                # không cho chuyển thiết bị sang cho trẻ khác
                if existing["child_id"] != child_id:
                    raise HTTPException(409,"Device belongs to another child")

                device_id = existing["device_id"]
                # thu hồi token agent cũ trước khi cấp token mới
                conn.execute(
                    """
                    UPDATE auth_tokens
                    SET revoked_at = ?
                    WHERE device_id = ?
                    AND token_type IN ('agent_access', 'agent_refresh')
                    AND revoked_at IS NULL
                    """,
                    (now_text, device_id)
                )

            else:
                # chỉ tạo device_id khi thiết bị mới dc enroll
                device_id = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO devices (
                        device_id, child_id, device_fingerprint
                    )
                    VALUES (?, ?, ?)
                    """,
                    (device_id, child_id, fingerprint)
                )

                conn.execute(
                    """
                    INSERT INTO device_state (
                        device_id, child_id, is_locked,
                        reason, policy_id, updated_at
                    )
                    VALUES (?, ?, 0, ?, ?, ?)
                    """,
                    (
                        device_id,
                        child_id,
                        "Initial enrollment",
                        "default",
                        now_text
                    )
                )

                initial_sig = sign_policy_data(
                    device_id=device_id,
                    policy_version=1,
                    daily_limit_minutes=120,
                    weekend_limit_minutes=120,
                    blocked_apps=[],
                    blocked_domains=[],
                    schedule=[],
                    updated_at=now_text,
                )
                conn.execute(
                    """
                    INSERT INTO policy (
                        device_id, daily_limit_minutes, weekend_limit_minutes,
                        blocked_apps, blocked_domains, schedule,
                        policy_version, signature, updated_at
                    )
                    VALUES (?, 120, 120, '[]', '[]', '[]', 1, ?, ?)
                    """,
                    (device_id, initial_sig, now_text)
                )

            conn.execute(
                "UPDATE pairing_codes SET used = 1 WHERE code = ? AND used = 0",
                (code,),
            )

            access_token = create_agent_token(
                conn, parent_id=parent_id, device_id=device_id
            )
            refresh_token = create_refresh_token(conn, parent_id=parent_id, device_id=device_id)
            return EnrollResponse(
                device_id=device_id,
                child_id=child_id,
                access_token=access_token,
                refresh_token=refresh_token,
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Device enrollment conflict")
