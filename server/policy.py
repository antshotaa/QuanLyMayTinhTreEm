from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pydantic import BaseModel, Field
from server.database import get_connection


def _get_policy_secret() -> bytes:
    """Load HMAC secret from environment; refuse default secret in production."""
    secret = os.getenv("OGK_POLICY_SECRET")
    if not secret:
        if os.getenv("OGK_ENV", "dev").lower() == "production":
            raise RuntimeError("OGK_POLICY_SECRET must be set in production mode")
        secret = "ogk-dev-policy-secret-change-in-prod"
    return secret.encode("utf-8")


TOGGLEABLE_CATEGORIES = ("social_media", "games", "age_inappropriate")


class PolicyPayload(BaseModel):
    daily_limit_minutes: int = 120
    weekend_limit_minutes: int | None = None
    blocked_apps: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    # None = chưa cấu hình, Agent dùng mặc định cho 6-11 tuổi.
    blocked_categories: list[str] | None = None
    schedule: list[list[int]] = Field(default_factory=list)


class PolicyResponse(PolicyPayload):
    device_id: str
    weekend_limit_minutes: int = 120
    policy_version: int = 1
    signature: str = ""
    updated_at: str


def sign_policy_data(
    device_id: str,
    policy_version: int,
    daily_limit_minutes: int,
    weekend_limit_minutes: int,
    blocked_apps: list[str],
    blocked_domains: list[str],
    schedule: list[list[int]],
    updated_at: str,
    allowed_domains: list[str] | None = None,
    blocked_categories: list[str] | None = None,
) -> str:
    data = {
        "device_id": device_id,
        "policy_version": policy_version,
        "daily_limit_minutes": daily_limit_minutes,
        "weekend_limit_minutes": weekend_limit_minutes,
        "blocked_apps": blocked_apps,
        "blocked_domains": blocked_domains,
        "schedule": schedule,
        "updated_at": updated_at,
    }
    # Chỉ ký khi có dữ liệu, để chữ ký của chính sách cũ vẫn hợp lệ.
    if allowed_domains:
        data["allowed_domains"] = allowed_domains
    # [] khác None: nghĩa là phụ huynh đã tắt nhóm, nên vẫn phải ký.
    if blocked_categories is not None:
        data["blocked_categories"] = blocked_categories
    canonical = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_get_policy_secret(), canonical, hashlib.sha256).hexdigest()


def verify_policy_signature(policy: PolicyResponse) -> bool:
    expected = sign_policy_data(
        device_id=policy.device_id,
        policy_version=policy.policy_version,
        daily_limit_minutes=policy.daily_limit_minutes,
        weekend_limit_minutes=policy.weekend_limit_minutes,
        blocked_apps=policy.blocked_apps,
        blocked_domains=policy.blocked_domains,
        schedule=policy.schedule,
        updated_at=policy.updated_at,
        allowed_domains=policy.allowed_domains,
        blocked_categories=policy.blocked_categories,
    )
    return hmac.compare_digest(expected, policy.signature)


def save_policy(device_id: str, policy: PolicyPayload) -> PolicyResponse:
    updated_at_time = datetime.now(timezone.utc).isoformat()
    weekend_limit = (
        policy.weekend_limit_minutes
        if policy.weekend_limit_minutes is not None
        else policy.daily_limit_minutes
    )
    blocked_apps_json = json.dumps(policy.blocked_apps)
    blocked_domains_json = json.dumps(policy.blocked_domains)
    allowed_domains_json = json.dumps(policy.allowed_domains)
    categories = policy.blocked_categories
    if categories is not None:
        # Nội dung không phù hợp lứa tuổi luôn bị chặn.
        categories = [
            c for c in TOGGLEABLE_CATEGORIES
            if c in categories or c == "age_inappropriate"
        ]
    categories_json = None if categories is None else json.dumps(categories)
    schedule_json = json.dumps(policy.schedule)

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT policy_version FROM policy WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        next_version = (existing["policy_version"] + 1) if existing else 1
        signature = sign_policy_data(
            device_id=device_id,
            policy_version=next_version,
            daily_limit_minutes=policy.daily_limit_minutes,
            weekend_limit_minutes=weekend_limit,
            blocked_apps=policy.blocked_apps,
            blocked_domains=policy.blocked_domains,
            schedule=policy.schedule,
            updated_at=updated_at_time,
            allowed_domains=policy.allowed_domains,
            blocked_categories=categories,
        )
        conn.execute(
            """
            INSERT INTO policy (
                device_id, daily_limit_minutes, weekend_limit_minutes,
                blocked_apps, blocked_domains, allowed_domains, schedule,
                policy_version, signature, updated_at, blocked_categories
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (device_id) DO UPDATE SET
                daily_limit_minutes = excluded.daily_limit_minutes,
                weekend_limit_minutes = excluded.weekend_limit_minutes,
                blocked_apps = excluded.blocked_apps,
                blocked_domains = excluded.blocked_domains,
                allowed_domains = excluded.allowed_domains,
                blocked_categories = excluded.blocked_categories,
                schedule = excluded.schedule,
                policy_version = excluded.policy_version,
                signature = excluded.signature,
                updated_at = excluded.updated_at
            """,
            (
                device_id,
                policy.daily_limit_minutes,
                weekend_limit,
                blocked_apps_json,
                blocked_domains_json,
                allowed_domains_json,
                schedule_json,
                next_version,
                signature,
                updated_at_time,
                categories_json,
            ),
        )

    return PolicyResponse(
        device_id=device_id,
        daily_limit_minutes=policy.daily_limit_minutes,
        weekend_limit_minutes=weekend_limit,
        blocked_apps=policy.blocked_apps,
        blocked_domains=policy.blocked_domains,
        allowed_domains=policy.allowed_domains,
        blocked_categories=categories,
        schedule=policy.schedule,
        policy_version=next_version,
        signature=signature,
        updated_at=updated_at_time,
    )


def get_policy(device_id: str) -> PolicyResponse | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM policy WHERE device_id = ?",
            (device_id,),
        ).fetchone()
    if row is None:
        return None
    return PolicyResponse(
        device_id=row["device_id"],
        daily_limit_minutes=row["daily_limit_minutes"],
        weekend_limit_minutes=row["weekend_limit_minutes"],
        blocked_apps=json.loads(row["blocked_apps"]),
        blocked_domains=json.loads(row["blocked_domains"]),
        allowed_domains=json.loads(row["allowed_domains"]),
        blocked_categories=(
            json.loads(row["blocked_categories"])
            if row["blocked_categories"]
            else None
        ),
        schedule=json.loads(row["schedule"]),
        policy_version=row["policy_version"],
        signature=row["signature"],
        updated_at=row["updated_at"],
    )
