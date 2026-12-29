"""Changing or resetting a password revokes the access tokens already issued (#7)."""

from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jose import jwt

import users.verification as verification_module
from users import token_is_current
from users.auth import get_auth_manager
from users.dependencies import get_current_user_optional, get_user_service
from users.models import PasswordResetConfirm, UserLogin, UserStatus, UserUpdate
from users.routes import create_user_router
from users.verification import (
    VerificationConfig, configure_verification, generate_token, hash_token
)

PASSWORD = "test_password_123"
NEW_PASSWORD = "another_password_456"


@pytest.fixture(autouse=True)
def default_policy(monkeypatch):
    monkeypatch.setattr(verification_module, "_verification_config", None)
    configure_verification(VerificationConfig())


@pytest.fixture
def client(user_service):
    app = FastAPI()
    app.include_router(create_user_router())
    app.dependency_overrides[get_user_service] = lambda: user_service
    return TestClient(app)


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def me(client, token):
    return client.get("/users/me", headers=bearer(token)).status_code


async def login(user_service, password=PASSWORD):
    token = await user_service.login(UserLogin(email="test@example.com", password=password))
    return token.access_token


async def reset_password(user_service, user_repository, user_id):
    raw = generate_token()
    await user_repository.create_password_reset_token(
        user_id, hash_token(raw), datetime.utcnow() + timedelta(hours=1)
    )
    await user_service.confirm_password_reset(
        PasswordResetConfirm(token=raw, new_password=NEW_PASSWORD)
    )


@pytest.mark.asyncio
class TestPasswordRevokesTokens:

    async def test_reset(self, client, user_service, user_repository, create_test_user):
        user = await create_test_user(status="active")
        stolen = await login(user_service)
        assert me(client, stolen) == 200

        await reset_password(user_service, user_repository, user.id)

        assert me(client, stolen) == 401
        assert me(client, await login(user_service, NEW_PASSWORD)) == 200

    async def test_change_returns_a_token_that_works(self, client, user_service, create_test_user):
        await create_test_user(status="active")
        this_device, other_device = await login(user_service), await login(user_service)

        response = client.post(
            "/users/change-password", headers=bearer(this_device),
            json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        )

        assert response.status_code == 200
        body = response.json()
        assert body["message"] == "Password changed successfully"
        assert body["token_type"] == "bearer" and body["expires_in"] == 1800
        assert me(client, this_device) == me(client, other_device) == 401
        assert me(client, body["access_token"]) == 200

    async def test_a_refused_change_revokes_nothing(self, client, user_service, create_test_user):
        await create_test_user(status="active")
        token = await login(user_service)

        response = client.post(
            "/users/change-password", headers=bearer(token),
            json={"current_password": "wrong", "new_password": NEW_PASSWORD},
        )

        assert response.status_code == 400
        assert me(client, token) == 200

    async def test_an_app_setting_the_hash_itself(
        self, client, user_service, user_repository, create_test_user
    ):
        created = await create_test_user(status="active")
        token = await login(user_service)

        user = await user_repository.get_user_by_id(created.id)
        user.hashed_password = get_auth_manager().hash_password(NEW_PASSWORD)
        user_repository.db.commit()

        assert me(client, token) == 401

    async def test_other_changes_revoke_nothing(self, client, user_service, create_test_user):
        user = await create_test_user(status="active")
        token = await login(user_service)

        await user_service.update_user(
            user.id, UserUpdate(first_name="New", status=UserStatus.ACTIVE)
        )

        assert me(client, token) == 200

    async def test_a_login_during_the_change_gets_a_revoked_token(
        self, client, user_service, user_repository, create_test_user, monkeypatch
    ):
        """The old password was checked before the change, so its token must not outlive it."""
        await create_test_user(status="active")
        touch = user_repository.touch_last_login

        async def change_first(user_id):
            await user_repository.set_password(
                user_id, get_auth_manager().hash_password(NEW_PASSWORD)
            )
            return await touch(user_id)

        monkeypatch.setattr(user_repository, "touch_last_login", change_first)

        assert me(client, await login(user_service)) == 401


@pytest.mark.asyncio
class TestTokensFromBeforeTheUpgrade:

    async def test_accepted_until_the_password_changes(
        self, client, user_service, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")
        old = get_auth_manager().create_access_token("test@example.com", user_id=user.id, scope="")
        assert me(client, old) == 200

        await reset_password(user_service, user_repository, user.id)

        assert me(client, old) == 401


@pytest.mark.asyncio
class TestAccountsThatComeBack:

    async def test_reactivated(self, client, user_service, create_test_user):
        user = await create_test_user(status="active")
        token = await login(user_service)

        await user_service.suspend_user(user.id)
        # Still the status check's answer, which says why (#61)
        assert me(client, token) == 403

        await user_service.reactivate_user(user.id)
        assert me(client, token) == 401
        assert me(client, await login(user_service)) == 200

    async def test_inactive_then_active_through_put(self, client, user_service, create_test_user):
        user = await create_test_user(status="active")
        token = await login(user_service)

        await user_service.update_user(user.id, UserUpdate(status=UserStatus.INACTIVE))
        assert me(client, token) == 403
        await user_service.update_user(user.id, UserUpdate(status=UserStatus.ACTIVE))
        assert me(client, token) == 401

    async def test_deletion_cancelled(
        self, client, user_service, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")
        token = await login(user_service)
        now = datetime.utcnow()
        deletion = await user_repository.create_account_deletion(user.id, now, now, {})
        await user_repository.cancel_account_deletion(deletion.id, status="active")

        assert me(client, token) == 401

    async def test_approving_a_pending_account_revokes_nothing(
        self, user_service, user_repository, create_test_user
    ):
        """Some apps let pending accounts browse with their own token."""
        user = await create_test_user(status="pending")
        await user_service.verify_user(user.id)

        assert (await user_repository.get_user_by_id(user.id)).token_version == 0


@pytest.mark.asyncio
class TestTokenVersion:

    async def test_not_in_api_responses(self, client, user_service, create_test_user):
        await create_test_user(status="active")
        body = client.get("/users/me", headers=bearer(await login(user_service))).json()
        assert not [key for key in body if "token_version" in key]

    async def test_optional_user_ignores_a_revoked_token(
        self, user_service, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")

        token = await login(user_service)

        class Credentials:
            credentials = token

        assert (await get_current_user_optional(Credentials(), user_service)).id == user.id
        await reset_password(user_service, user_repository, user.id)
        assert await get_current_user_optional(Credentials(), user_service) is None

    async def test_token_is_current_takes_a_user_row_or_a_response(
        self, user_service, user_repository, create_test_user
    ):
        user = await create_test_user(status="active")
        data = get_auth_manager().verify_token(await login(user_service))
        assert token_is_current(data, await user_repository.get_user_by_id(user.id))
        assert token_is_current(data, await user_service.get_user_by_id(user.id))

        await reset_password(user_service, user_repository, user.id)

        assert not token_is_current(data, await user_repository.get_user_by_id(user.id))
        assert not token_is_current(data, await user_service.get_user_by_id(user.id))

    async def test_a_non_integer_version_is_rejected(self, auth_config, auth_manager):
        for bad in ["0", 0.5, True]:
            token = jwt.encode(
                {"sub": "test@example.com", "ver": bad},
                auth_config.secret_key, algorithm=auth_config.algorithm,
            )
            assert auth_manager.verify_token(token) is None
