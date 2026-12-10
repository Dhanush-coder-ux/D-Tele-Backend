from unittest.mock import patch

import jwt
import pytest

from app.core.security import generate_opaque_token


@pytest.mark.asyncio
async def test_dauth_callback_completes_only_the_originating_desktop_attempt(client):
    state = None

    async def provider(settings, path, **fields):
        nonlocal state
        if path == "/auth":
            state = fields["additional_infos"]["dtele_state"]
            return {"signin_url": "https://dauth.debuggerstechnologies.com/auth/request/test/signin"}
        assert path == "/auth/authenticated-user"
        return {
            "token": jwt.encode(
                {
                    "additional_infos": {"dtele_state": state},
                    "email": "dtele-user@example.com",
                    "auth_provider": "google",
                    "provider_user_id": "account-42",
                },
                "test-provider-signing-key-only",
                algorithm="HS256",
            )
        }

    with patch("app.api.v1.dauth._call_dauth", side_effect=provider):
        async def sign_in(code):
            started = await client.post("/api/v1/auth/dauth/start")
            assert started.status_code == 200
            attempt = started.json()["attempt"]
            assert attempt != state
            body = {"attempt": attempt}
            assert (await client.post("/api/v1/auth/dauth/complete", json=body)).status_code == 204

            callback = await client.get("/api/v1/auth/dauth/callback", params={"token_id": code})
            assert callback.status_code == 200
            assert "no-store" in callback.headers["cache-control"]
            assert (await client.post(
                "/api/v1/auth/dauth/complete", json={"attempt": generate_opaque_token(32)}
            )).status_code == 204
            completed = await client.post("/api/v1/auth/dauth/complete", json=body)
            assert completed.status_code == 200
            assert (await client.post("/api/v1/auth/dauth/complete", json=body)).status_code == 204
            return completed.json()

        first = await sign_in("provider-code-one")
        second = await sign_in("provider-code-two")
        assert first["user"]["id"] == second["user"]["id"]
        refreshed = await client.post("/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
        assert refreshed.status_code == 200
        assert refreshed.json()["refresh_token"] != first["refresh_token"]


@pytest.mark.asyncio
async def test_returning_gmail_links_legacy_account_and_preserves_original_identity(client):
    email = "returning-dtele-user@gmail.com"
    password = "existing-dtele-password"
    registered = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert registered.status_code == 201
    existing_id = registered.json()["user"]["id"]
    state = None
    claims = {}

    async def provider(settings, path, **fields):
        nonlocal state
        if path == "/auth":
            state = fields["additional_infos"]["dtele_state"]
            return {"signin_url": "https://dauth.debuggerstechnologies.com/auth/request/test/signin"}
        return {"token": jwt.encode(
            {"additional_infos": {"dtele_state": state}, "email": email, **claims},
            "test-provider-signing-key-only", algorithm="HS256",
        )}

    async def begin():
        started = await client.post("/api/v1/auth/dauth/start")
        callback = await client.get("/api/v1/auth/dauth/callback", params={"token_id": "provider-code"})
        assert callback.status_code == 200
        return {"attempt": started.json()["attempt"]}

    with patch("app.api.v1.dauth._call_dauth", side_effect=provider):
        claims = {"auth_provider": "google", "provider_user_id": "google-stable-id"}
        attempt = await begin()
        required = await client.post("/api/v1/auth/dauth/complete", json=attempt)
        assert required.json()["error"]["code"] == "DAUTH_LEGACY_PASSWORD_REQUIRED"
        denied = await client.post(
            "/api/v1/auth/dauth/complete", json={**attempt, "legacy_password": "wrong"}
        )
        assert denied.json()["error"]["code"] == "DAUTH_LEGACY_PASSWORD_INVALID"
        linked = await client.post("/api/v1/auth/dauth/complete", json={**attempt, "legacy_password": password})
        assert linked.json()["user"]["id"] == existing_id

        returning = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        assert returning.json()["user"]["id"] == existing_id

        claims = {"auth_provider": "google", "provider_user_id": "different-google-id"}
        conflict = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        assert conflict.json()["error"]["code"] == "DAUTH_ACCOUNT_EXISTS"

        claims = {"auth_provider": "email_otp", "email_verified": True}
        code_login = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        assert code_login.json()["user"]["id"] == existing_id

        claims = {"auth_provider": "email_otp"}
        unverified = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        assert unverified.json()["error"]["code"] == "DAUTH_ACCOUNT_EXISTS"

        email = "previous-email-code-user@gmail.com"
        claims = {"auth_provider": "email_otp", "email_verified": True}
        otp_account = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        claims = {"auth_provider": "google", "provider_user_id": "another-google-id"}
        upgraded = await client.post("/api/v1/auth/dauth/complete", json=await begin())
        assert upgraded.json()["user"]["id"] == otp_account.json()["user"]["id"]
