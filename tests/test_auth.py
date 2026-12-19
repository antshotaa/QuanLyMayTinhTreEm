
import pytest
import hashlib

from server.database import get_connection, init_db
from server.auth import (
    verify_token,
    create_token,
    create_agent_token,
    create_refresh_token,
    create_expired_token,
    revoke_token,
    register,
    login,
    LoginRequest,
)

@pytest.fixture(autouse=True)
def setup_database():
    init_db()

@pytest.fixture
def conn():
    connection = get_connection()
    try:
        yield connection
    finally:
        connection.close()

def test_valid_parent_token():
    token = create_token(user_id=1)

    result = verify_token(token, "parent_access")

    assert result is not None
    assert result["user_id"] == 1

def test_valid_agent_token(conn):
    token = create_agent_token(
        conn,
        parent_id=1,
        device_id="device_01"
    )
    conn.commit()

    result = verify_token(token, "agent_access")

    assert result is not None
    assert result["user_id"] == 1
    assert result["device_id"] == "device_01"

def test_wrong_token_type(conn):
    token = create_agent_token(
        conn,
        parent_id=1,
        device_id="device_01"
    )
    conn.commit()

    assert verify_token(token, "parent_access") is None

def test_expired_token(conn):
    token = create_expired_token(
        conn,
        parent_id=1,
        device_id="device_01"
    )
    conn.commit()

    assert verify_token(token, "parent_access") is None

def test_revoked_token():
    token = create_token(user_id=1)

    assert revoke_token(token) is True
    assert verify_token(token, "parent_access") is None

def test_invalid_token():
    result = verify_token(
        "this_is_not_a_valid_token",
        "parent_access"
    )

    assert result is None

def test_revoked_agent_token(conn):
    token = create_agent_token(
        conn,
        parent_id=1,
        device_id="device_01"
    )
    conn.commit()

    assert revoke_token(token) is True
    assert verify_token(token, "agent_access") is None

def test_refresh_token_rejected(conn):
    token = create_refresh_token(
        conn,
        parent_id=1,
        device_id="device_01"
    )
    conn.commit()

    assert verify_token(token, "agent_access") is None
    assert verify_token(token, "parent_access") is None




def test_register_success():
    data = LoginRequest(
        username="test_user",
        password="password123"
    )

    assert register(data) is True

def test_register_duplicate_username():
    data = LoginRequest(
        username="duplicate_user",
        password="password123"
    )
    assert register(data) is True
    assert register(data) is False

def test_login_success():
    data = LoginRequest(
        username="login_user",
        password="password123"
    )

    register(data)

    user_id = login(data)

    assert user_id is not None

def test_login_wrong_password():
    register(
        LoginRequest(
            username="wrong_pass_user",
            password="password123"
        )
    )

    result = login(
        LoginRequest(
            username="wrong_pass_user",
            password="wrongpassword"
        )
    )

    assert result is None

def test_login_nonexistent_user():
    result = login(
        LoginRequest(
            username="unknown_user",
            password="password123"
        )
    )

    assert result is None

def test_password_is_hashed():
    password = "password123"

    register(
        LoginRequest(
            username="hash_user",
            password=password
        )
    )

    with get_connection() as conn:
        row = conn.execute(
            "SELECT password FROM users WHERE username = ?",
            ("hash_user",)
        ).fetchone()

    assert row is not None
    assert row["password"] != password
    assert ":" in row["password"]
