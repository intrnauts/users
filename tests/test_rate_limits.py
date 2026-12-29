"""Limits on failed logins and account emails, per account (#6)."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

import users.service as service_module
import users.verification as verification_module
from users.dependencies import get_user_service
from users.models import PasswordResetRequest, RateLimit, UserStatus, UserUpdate
from users.repository import SQLAlchemyUserRepository
from users.routes import create_user_router
from users.verification import (
    VerificationConfig, configure_verification, generate_token, hash_token
)

EMAIL = "test@example.com"
PASSWORD = "test_password_123"
NEW_PASSWORD = "another_password_456"


class Outbox:
    def __init__(self):
        self.resets = []
        self.verifications = []

    async def send_password_reset_email(self, recipient_email, reset_token, **_):
        self.resets.append(reset_token)
        return True

    async def send_verification_email(self, recipient_email, verification_token, **_):
        self.verifications.append(verification_token)
        return True


@pytest.fixture(autouse=True)
def policy(monkeypatch):
    monkeypatch.setattr(verification_module, "_verification_config", None)
    configure_verification(VerificationConfig(send_verification_on_register=False))


@pytest.fixture
def outbox(monkeypatch):
    box = Outbox()
    monkeypatch.setattr(service_module, "get_email_service", lambda: box)
    return box


@pytest.fixture
def clock(monkeypatch):
    """Moves the service's time forward: clock(minutes=5)."""
    offset = [timedelta(0)]

    class Clock(datetime):
        @classmethod
        def utcnow(cls):
            return datetime.utcnow() + offset[0]

    monkeypatch.setattr(service_module, "datetime", Clock)

    def advance(**kwargs):
        offset[0] += timedelta(**kwargs)

    return advance


@pytest.fixture
def client(user_service):
    app = FastAPI()
    app.include_router(create_user_router())
    app.dependency_overrides[get_user_service] = lambda: user_service
    return TestClient(app)


def login(client, password=PASSWORD, email=EMAIL):
    return client.post("/users/login", json={"email": email, "password": password})


def fail(client, times):
    return [login(client, "wrong").status_code for _ in range(times)]


@pytest.mark.asyncio
class TestLogin:

    async def test_paused_after_ten_wrong_passwords(self, client, create_test_user, clock):
        await create_test_user(status="active")

        assert fail(client, 10) == [401] * 10
        refused = login(client)

        assert refused.status_code == 429
        assert refused.json()["detail"] == (
            "Too many failed login attempts. Try again in 15 minutes, or reset your password."
        )
        assert 0 < int(refused.headers["Retry-After"]) <= 900

        clock(minutes=14)
        assert login(client).status_code == 429
        # Trying during the pause didn't extend it
        clock(minutes=1, seconds=1)
        assert login(client).status_code == 200

    async def test_a_pause_that_ended_starts_a_new_count(self, client, create_test_user, clock):
        await create_test_user(status="active")
        fail(client, 10)
        clock(minutes=15, seconds=1)
        assert fail(client, 11) == [401] * 10 + [429]

    async def test_a_correct_password_clears_the_count(self, client, create_test_user):
        await create_test_user(status="active")
        for _ in range(3):
            assert fail(client, 9) == [401] * 9
            assert login(client).status_code == 200

    async def test_old_failures_stop_counting(self, client, create_test_user, clock):
        await create_test_user(status="active")
        fail(client, 9)
        clock(minutes=15, seconds=1)
        assert fail(client, 9) == [401] * 9
        assert login(client).status_code == 200

    async def test_other_accounts_and_unknown_addresses(self, client, create_test_user):
        await create_test_user(status="active")
        await create_test_user(email="other@example.com", username="other", status="active")
        fail(client, 11)

        assert login(client, email="other@example.com").status_code == 200
        assert {
            login(client, "wrong", "nobody@example.com").status_code for _ in range(12)
        } == {401}

    async def test_a_password_reset_lifts_the_pause(
        self, client, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")
        fail(client, 10)
        raw = generate_token()
        await user_repository.create_password_reset_token(
            user.id, hash_token(raw), datetime.utcnow() + timedelta(hours=1)
        )

        assert client.post(
            "/users/password-reset/confirm", json={"token": raw, "new_password": NEW_PASSWORD}
        ).status_code == 200
        assert login(client, NEW_PASSWORD).status_code == 200

    async def test_open_sessions_keep_working(self, client, create_test_user):
        await create_test_user(status="active")
        token = login(client).json()["access_token"]
        fail(client, 11)
        me = client.get("/users/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200

    async def test_a_right_password_on_a_refused_account_isnt_a_failure(
        self, client, create_test_user
    ):
        await create_test_user(status="pending")
        assert {login(client).status_code for _ in range(12)} == {401}

    async def test_failures_dont_touch_the_account(self, client, user_repository, create_test_user):
        user = await create_test_user(status="active")
        before = (await user_repository.get_user_by_id(user.id)).updated_at
        fail(client, 3)
        assert (await user_repository.get_user_by_id(user.id)).updated_at == before


@pytest.mark.asyncio
class TestEmails:

    @pytest.mark.parametrize("path, sent", [
        ("/users/password-reset/request", "resets"),
        ("/users/verify-email/resend", "verifications"),
    ])
    async def test_one_a_minute_and_five_an_hour(
        self, client, outbox, clock, create_test_user, path, sent
    ):
        await create_test_user(status="active")

        def ask():
            response = client.post(path, json={"email": EMAIL})
            return response.status_code, response.json()

        first = ask()
        assert ask() == first
        assert len(getattr(outbox, sent)) == 1

        for _ in range(8):
            clock(minutes=2)
            assert ask() == first
        assert len(getattr(outbox, sent)) == 5

        clock(hours=1)
        assert ask() == first
        assert len(getattr(outbox, sent)) == 6

    async def test_a_refused_request_leaves_the_last_link_working(
        self, client, outbox, create_test_user
    ):
        await create_test_user(status="active")
        for _ in range(3):
            client.post("/users/password-reset/request", json={"email": EMAIL})

        assert client.post("/users/password-reset/confirm", json={
            "token": outbox.resets[-1], "new_password": NEW_PASSWORD
        }).status_code == 200

    async def test_the_two_kinds_count_apart(self, client, outbox, create_test_user):
        await create_test_user(status="active")
        client.post("/users/password-reset/request", json={"email": EMAIL})
        client.post("/users/verify-email/resend", json={"email": EMAIL})
        assert (len(outbox.resets), len(outbox.verifications)) == (1, 1)

    async def test_server_code_isnt_limited(self, user_service, outbox, create_test_user):
        """Includes the reset forced by an email-change cancel or revert."""
        await create_test_user(status="active")
        for _ in range(7):
            await user_service.request_password_reset(PasswordResetRequest(email=EMAIL))
        assert len(outbox.resets) == 7


@pytest.mark.asyncio
class TestStorage:

    async def test_off_never_touches_the_table(
        self, client, outbox, user_repository, create_test_user
    ):
        """So an app that turns the limits off can skip migration 0009."""
        configure_verification(VerificationConfig(
            send_verification_on_register=False,
            login_max_attempts=0, email_min_interval_seconds=0, email_max_per_hour=0,
        ))
        await create_test_user(status="active")
        user_repository.db.execute(text("DROP TABLE users.rate_limits"))
        user_repository.db.commit()

        assert fail(client, 12) == [401] * 12
        assert login(client).status_code == 200
        for _ in range(2):
            client.post("/users/password-reset/request", json={"email": EMAIL})
        assert client.post("/users/password-reset/confirm", json={
            "token": outbox.resets[-1], "new_password": NEW_PASSWORD
        }).status_code == 200

    async def test_deleting_the_user_removes_its_rows(
        self, client, user_service, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")
        fail(client, 1)
        await user_service.update_user(user.id, UserUpdate(status=UserStatus.INACTIVE))
        assert await user_service.delete_user(user.id)
        assert user_repository.db.query(RateLimit).count() == 0

    async def test_attempts_made_at_once_are_all_counted(
        self, test_db, postgres_server, create_test_user
    ):
        if postgres_server is None:
            pytest.skip("SQLite has no row locks")
        user = await create_test_user(status="active")
        now = datetime.utcnow()

        def attempt(_):
            with test_db() as session:
                return asyncio.run(SQLAlchemyUserRepository(session).count_attempt(
                    user.id, "login", now, max_attempts=10, window=timedelta(minutes=15)
                ))

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(attempt, range(24)))

        assert results.count(None) == 10
