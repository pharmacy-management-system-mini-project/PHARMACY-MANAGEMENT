"""The login page must slow down password guessing.

These tests never touch a real database: the connection is replaced with a
MagicMock, and the guard's own store is cleared between tests.
"""
from unittest.mock import patch, MagicMock

import pytest
from werkzeug.security import generate_password_hash

import app as module

GOOD_PASSWORD = "right-password"
ADDRESS = "203.0.113.9"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def clean_guard():
    module._failed_logins.clear()
    yield
    module._failed_logins.clear()


@pytest.fixture
def client():
    module.app.config.update(TESTING=True, SECRET_KEY="test-only-not-a-deployment-secret")
    with module.app.test_client() as c:
        yield c


@pytest.fixture(scope="module")
def stored_hash():
    return generate_password_hash(GOOD_PASSWORD)


def csrf(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def fake_db(stored_password):
    db = MagicMock()
    db.cursor.return_value.fetchone.return_value = {
        "USERNAME": "laya",
        "PASSWORD": stored_password,
    }
    return db


def login(client, token, password, address=ADDRESS, username="laya", stored=None):
    with patch.object(module, "get_db_connection", return_value=fake_db(stored)):
        return client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            headers={"X-Forwarded-For": address},
        )


def test_wrong_passwords_lock_the_pair_out(client, stored_hash):
    token = csrf(client)
    for _ in range(module.MAX_FAILED_LOGINS):
        assert login(client, token, "wrong", stored=stored_hash).status_code == 302

    with patch.object(module, "get_db_connection",
                      side_effect=AssertionError("must not reach the database while locked")):
        blocked = client.post(
            "/login",
            data={"csrf_token": token, "username": "laya", "password": GOOD_PASSWORD},
            headers={"X-Forwarded-For": ADDRESS},
            follow_redirects=True,
        )
    assert b"Too many failed attempts" in blocked.data


def test_the_count_survives_a_fresh_session(client, stored_hash):
    for _ in range(module.MAX_FAILED_LOGINS):
        login(client, csrf(client), "wrong", stored=stored_hash)
    with patch.object(module, "get_db_connection",
                      side_effect=AssertionError("must not reach the database while locked")):
        blocked = client.post(
            "/login",
            data={"csrf_token": csrf(client), "username": "laya", "password": GOOD_PASSWORD},
            headers={"X-Forwarded-For": ADDRESS},
            follow_redirects=True,
        )
    assert b"Too many failed attempts" in blocked.data


def test_a_right_password_clears_the_count(client, stored_hash):
    for _ in range(module.MAX_FAILED_LOGINS - 1):
        login(client, csrf(client), "wrong", stored=stored_hash)
    assert login(client, csrf(client), GOOD_PASSWORD, stored=stored_hash).status_code == 302
    assert module.login_locked_for(module.login_attempt_key("laya", ADDRESS)) == 0

    login(client, csrf(client), "wrong", stored=stored_hash)
    assert module.login_locked_for(module.login_attempt_key("laya", ADDRESS)) == 0


def test_another_address_is_not_locked(client, stored_hash):
    token = csrf(client)
    for _ in range(module.MAX_FAILED_LOGINS):
        login(client, token, "wrong", stored=stored_hash)
    allowed = login(client, csrf(client), GOOD_PASSWORD, address="198.51.100.7", stored=stored_hash)
    assert allowed.status_code == 302
    assert allowed.headers["Location"].endswith("/dashboard")


def test_another_username_is_not_locked(client, stored_hash):
    token = csrf(client)
    for _ in range(module.MAX_FAILED_LOGINS):
        login(client, token, "wrong", stored=stored_hash)
    other = login(client, csrf(client), GOOD_PASSWORD, username="someone-else", stored=stored_hash)
    assert other.status_code == 302
    assert other.headers["Location"].endswith("/dashboard")


def test_unknown_pair_is_allowed():
    assert module.login_locked_for("10.0.0.1|nobody") == 0


def test_the_lock_expires(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(module.time, "monotonic", clock)
    monkeypatch.setattr(module, "FAILED_LOGIN_WINDOW", 60)
    key = module.login_attempt_key("laya", ADDRESS)
    for _ in range(module.MAX_FAILED_LOGINS):
        module.record_login_failure(key)
    assert module.login_locked_for(key) > 0
    clock.advance(61)
    assert module.login_locked_for(key) == 0


def test_the_store_is_bounded(monkeypatch):
    monkeypatch.setattr(module, "MAX_TRACKED_LOGINS", 2)
    for name in ("a", "b", "c"):
        module.record_login_failure(module.login_attempt_key(name, ADDRESS))
    assert len(module._failed_logins) <= 2
