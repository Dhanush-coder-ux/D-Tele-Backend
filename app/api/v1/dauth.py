import json
import re
from time import time
from urllib.parse import urlsplit

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, Response
import httpx
import jwt
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import enforce_api_rate_limit, enforce_auth_rate_limit, get_db_session
from app.core.config import Settings
from app.core.exceptions import AppError, AuthenticationError, ServiceUnavailableError
from app.core.security import generate_opaque_token, hash_refresh_token
from app.schemas.auth import AuthTokenResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth/dauth", tags=["Authentication"])
DAUTH_API = "https://api.dauth.debuggerstechnologies.com"
DAUTH_SIGN_IN_HOST = "dauth.debuggerstechnologies.com"
ATTEMPT_TTL = 600
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


class DAuthPollRequest(BaseModel):
    attempt: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    legacy_password: str | None = Field(default=None, min_length=1, max_length=128)


async def _call_dauth(settings: Settings, path: str, **fields: object) -> dict:
    if not settings.dauth_client_secret:
        raise ServiceUnavailableError("DAUTH_NOT_CONFIGURED", "DTele sign-in is not configured on the server.")

    try:
        async with httpx.AsyncClient(timeout=12, follow_redirects=False) as client:
            result = await client.post(
                DAUTH_API + path,
                json={
                    "auth_template_id": settings.dauth_template_id,
                    "client_secret": settings.dauth_client_secret,
                    **fields,
                },
            )
        if path == "/auth/authenticated-user" and result.status_code in (400, 401, 403, 404, 410, 422):
            raise AuthenticationError("DAUTH_CODE_INVALID", "The DAuth sign-in code is invalid or expired.")
        result.raise_for_status()
        data = result.json()
        if isinstance(data, dict):
            return data
    except (httpx.HTTPError, ValueError):
        pass
    raise ServiceUnavailableError("DAUTH_UNAVAILABLE", "DTele could not complete the request with DAuth.")


@router.post("/start", dependencies=[Depends(enforce_auth_rate_limit)])
async def start(request: Request, response: Response) -> dict[str, str]:
    attempt = generate_opaque_token(32)
    state = hash_refresh_token(attempt)
    data = await _call_dauth(
        request.app.state.settings, "/auth", additional_infos={"dtele_state": state}
    )
    sign_in = data.get("signin_url")
    parsed = urlsplit(sign_in) if isinstance(sign_in, str) else None
    if parsed is None or parsed.scheme != "https" or parsed.netloc != DAUTH_SIGN_IN_HOST:
        raise ServiceUnavailableError("DAUTH_INVALID_URL", "DAuth returned an invalid sign-in link.")

    if not await request.app.state.redis_manager.set_value(f"dauth:pending:{state}", "1", ATTEMPT_TTL, nx=True):
        raise ServiceUnavailableError()
    response.headers.update(NO_STORE)
    return {"attempt": attempt, "sign_in_url": sign_in}


@router.get("/callback", dependencies=[Depends(enforce_auth_rate_limit)], response_class=HTMLResponse)
async def callback(
    request: Request, token_id: str = Query(min_length=8, max_length=512)
) -> HTMLResponse:
    settings: Settings = request.app.state.settings
    data = await _call_dauth(settings, "/auth/authenticated-user", token_id=token_id)
    try:
        # Claims come only from the fixed DAuth HTTPS exchange, never from a caller-provided JWT.
        claims = jwt.decode(data["token"], options={"verify_signature": False})
        state = claims["additional_infos"]["dtele_state"]
        if not isinstance(state, str) or not re.fullmatch(r"[0-9a-f]{64}", state):
            raise ValueError("Invalid sign-in state")
        email = validate_email(claims["email"], check_deliverability=False).normalized.lower()
        provider = claims.get("auth_provider")
        subject = claims.get("provider_user_id")
        verified = claims.get("email_verified")
        if verified is False or verified == "false":
            raise ValueError("Unverified email")
        email_parts = [settings.dauth_template_id, "email", email]
        identity_parts = [settings.dauth_template_id, provider, str(subject)] if provider and subject else email_parts
        identity = hash_refresh_token(json.dumps(identity_parts))
        gmail = email.endswith("@gmail.com")
        verified_google_gmail = gmail and provider == "google" and bool(subject)
        verified_gmail_code = (
            gmail and verified in (True, "true") and provider in (None, "email", "email_otp", "otp")
            and identity_parts == email_parts
        )
    except (jwt.InvalidTokenError, EmailNotValidError, KeyError, TypeError, ValueError):
        raise AuthenticationError("DAUTH_IDENTITY_INVALID", "DAuth did not return a usable sign-in identity.") from None

    redis = request.app.state.redis_manager
    if not await redis.take_value(f"dauth:pending:{state}"):
        raise AuthenticationError("DAUTH_ATTEMPT_EXPIRED", "Start sign-in again from DTele.")
    result = {
        "identity": identity, "email": email,
        "email_identity": hash_refresh_token(json.dumps(email_parts)),
        "verified_google_gmail": verified_google_gmail, "verified_gmail_code": verified_gmail_code,
        "expires_at": time() + 300,
    }
    if not await redis.set_json(f"dauth:ready:{state}", result, 300):
        raise ServiceUnavailableError()
    return HTMLResponse(
        "<!doctype html><html lang=en><meta charset=utf-8><title>DTele sign-in</title>"
        "<h1>Continue in DTele</h1><p>Return to the desktop app to finish signing in.</p></html>",
        headers=NO_STORE,
    )


@router.post("/complete", response_model=AuthTokenResponse, dependencies=[Depends(enforce_api_rate_limit)])
async def complete(
    request: Request, response: Response, body: DAuthPollRequest, db: AsyncSession = Depends(get_db_session)
) -> AuthTokenResponse | Response:
    state = hash_refresh_token(body.attempt)
    redis = request.app.state.redis_manager
    key = f"dauth:ready:{state}"
    if body.legacy_password is not None:
        await request.app.state.rate_limiter.check_limit(
            bucket="dauth-legacy-password", subject=state, max_requests=5, window_seconds=60
        )
    raw = await redis.take_value(key)
    if raw is None:
        if body.legacy_password is not None:
            raise AuthenticationError("DAUTH_ATTEMPT_EXPIRED", "Start sign-in again from DTele.")
        return Response(status_code=204, headers=NO_STORE)
    result = json.loads(raw)
    ttl = int(result.pop("expires_at", time() + 60) - time())
    if ttl <= 0:
        raise AuthenticationError("DAUTH_ATTEMPT_EXPIRED", "Start sign-in again from DTele.")
    result.setdefault("email_identity", hash_refresh_token(json.dumps([
        request.app.state.settings.dauth_template_id, "email", result["email"]
    ])))
    response.headers.update(NO_STORE)
    try:
        return await AuthService(db, request.app.state.settings).login_dauth_user(
            **result, legacy_password=body.legacy_password
        )
    except AppError as exc:
        if exc.code in ("DAUTH_LEGACY_PASSWORD_REQUIRED", "DAUTH_LEGACY_PASSWORD_INVALID"):
            await redis.set_json(key, {**result, "expires_at": time() + ttl}, ttl)
        raise
