import pytest


from server import database
from server.auth import register, LoginRequest

@pytest.fixture
def conn():
    connection = database.get_connection()
    yield connection
    connection.close()

@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    from server.routes import auth_rate_limiter

    auth_rate_limiter.reset()
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test_events.db")
    database.init_db()


@pytest.fixture
def parent_id():
    assert register(LoginRequest(username="parent_test", password="test-password-123"))
    with database.get_connection() as conn:
        return conn.execute(
            "SELECT id FROM users WHERE username = ?", ("parent_test",)
        ).fetchone()["id"]


@pytest.fixture
def child_id(parent_id):
    child = "child_test_001"
    with database.get_connection() as conn:
        conn.execute(
            "INSERT INTO children (child_id, parent_id) VALUES (?, ?)",
            (child, parent_id),
        )
    return child


@pytest.fixture
def enrolled_device(parent_id, child_id):
    from server.enroll import create_pairing_code, EnrollRequest, enroll

    code = create_pairing_code(parent_id, child_id)
    result = enroll(EnrollRequest(
        pairing_code=code.pairing_code,
        device_fingerprint="0123456789abcdef-device-test",
    ))
    return result
