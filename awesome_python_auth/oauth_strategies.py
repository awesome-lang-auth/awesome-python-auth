"""Social login strategies: Google, GitHub and any OAuth 2.0 provider.

The counterpart of awesome-node-auth's ``GoogleStrategy``, ``GithubStrategy`` and
``GenericOAuthStrategy``.  Usage::

    async def find_or_create_user(profile: OAuthProfile) -> StoredUser | None:
        # Look people up by provider + profile.id, never by the address alone.
        ...

    config = AuthConfig(
        access_token_secret="...",
        oauth_strategies=[
            GoogleStrategy(
                client_id="...",
                client_secret="...",
                callback_url="https://example.com/auth/oauth/google/callback",
                find_or_create_user=find_or_create_user,
            )
        ],
    )

The router then serves ``/oauth/google`` and ``/oauth/google/callback``.  The login is bound to the browser that
started it by a signed, short-lived cookie holding the ``state`` and the PKCE verifier.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import urlencode

import httpx
import jwt

from .models import StoredUser

STATE_TTL_SECONDS = 600


class OAuthError(Exception):
    """A social login that cannot be completed.  *code* is safe to show; the message holds no token."""

    def __init__(self, code: str, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class OAuthProfile:
    """Who signed in, as told by the provider."""

    provider: str
    id: str
    email: str = ""
    email_verified: bool = False
    name: str | None = None
    picture: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class OAuthTokens:
    """What the provider's token endpoint answered."""

    access_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    id_token: str | None = field(default=None, repr=False)
    expires_in: int | None = None
    scope: str = ""


#: Returns the user to log in, a dict as ``on_oauth_callback`` may return, or ``None`` to refuse.
FindOrCreateUser = Callable[[OAuthProfile], Awaitable["StoredUser | str | dict[str, Any] | None"]]


class GenericOAuthStrategy:
    """Authorization Code + PKCE ``S256`` with a JSON user-info endpoint.

    Parameters
    ----------
    name:
        Provider name in the routes: ``/oauth/{name}``.
    callback_url:
        Absolute URL of ``<api_prefix>/oauth/{name}/callback``, as registered at the provider.
    find_or_create_user:
        Async callable that maps an :class:`OAuthProfile` to a local user.  Return ``None`` to refuse.
    map_profile:
        Optional function from the user-info document to an :class:`OAuthProfile`.  Without it the OpenID Connect
        names are read (``sub`` or ``id``, ``email``, ``email_verified``, ``name``, ``picture``).
    additional_auth_params:
        More parameters for the authorization URL (e.g. ``{"prompt": "select_account"}``).
    http_client:
        Optional shared ``httpx.AsyncClient``.  Without it one is opened for each login.
    """

    def __init__(
        self,
        *,
        name: str,
        client_id: str,
        client_secret: str,
        authorization_url: str,
        token_url: str,
        user_info_url: str,
        callback_url: str,
        find_or_create_user: FindOrCreateUser,
        scope: str | list[str] = "openid email profile",
        map_profile: Callable[[dict[str, Any]], OAuthProfile] | None = None,
        additional_auth_params: Mapping[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not client_id or not client_secret:
            raise ValueError(f"{name}: client_id and client_secret are required")
        self.name = name
        self.client_id = client_id
        self._client_secret = client_secret
        self.authorization_url = authorization_url
        self.token_url = token_url
        self.user_info_url = user_info_url
        self.callback_url = callback_url
        self.find_or_create_user = find_or_create_user
        self.scope = scope if isinstance(scope, str) else " ".join(scope)
        self._map_profile = map_profile
        self._additional_auth_params = dict(additional_auth_params or {})
        self._http = http_client

    def get_authorization_url(self, state: str, code_challenge: str) -> str:
        """The provider's page to send the browser to."""
        params = {
            **self._additional_auth_params,
            "client_id": self.client_id,
            "redirect_uri": self.callback_url,
            "response_type": "code",
            "scope": self.scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{self.authorization_url}?{urlencode(params)}"

    async def exchange_code(self, code: str, code_verifier: str) -> OAuthTokens:
        """Trade the one-time *code* for the provider's tokens."""
        data = await self._json(
            "POST",
            self.token_url,
            "OAUTH_TOKEN_EXCHANGE_FAILED",
            data={
                "code": code,
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "redirect_uri": self.callback_url,
                "grant_type": "authorization_code",
                "code_verifier": code_verifier,
            },
        )
        if not isinstance(data, dict) or not data.get("access_token"):  # GitHub answers 200 with {"error": ...}
            raise OAuthError("OAUTH_TOKEN_EXCHANGE_FAILED", f"{self.name}: no access token in the answer")
        return OAuthTokens(
            access_token=data["access_token"],
            refresh_token=data.get("refresh_token"),
            id_token=data.get("id_token"),
            expires_in=data.get("expires_in"),
            scope=data.get("scope") or "",
        )

    async def get_user_profile(self, access_token: str) -> OAuthProfile:
        """Ask the provider who the *access_token* belongs to."""
        raw = await self._json("GET", self.user_info_url, "OAUTH_PROFILE_FAILED", token=access_token)
        if not isinstance(raw, dict):
            raise OAuthError("OAUTH_PROFILE_FAILED", f"{self.name}: unexpected user-info answer")
        profile = self._map_profile(raw) if self._map_profile else self.default_profile(raw)
        if not profile.id:
            raise OAuthError("OAUTH_PROFILE_FAILED", f"{self.name}: the profile has no id")
        return profile

    def default_profile(self, raw: dict[str, Any]) -> OAuthProfile:
        account = raw.get("sub") if raw.get("sub") is not None else raw.get("id")
        return OAuthProfile(
            provider=self.name,
            id=str(account) if account is not None else "",
            email=str(raw.get("email") or ""),
            email_verified=raw.get("email_verified") is True,
            name=raw.get("name"),
            picture=raw.get("picture"),
            raw=raw,
        )

    async def handle_callback(self, code: str, code_verifier: str) -> StoredUser | str | dict[str, Any] | None:
        """The whole second half of the login: code, tokens, profile, local user."""
        tokens = await self.exchange_code(code, code_verifier)
        return await self.find_or_create_user(await self.get_user_profile(tokens.access_token))

    async def _json(self, method: str, url: str, error: str, *, token: str | None = None, **options: Any) -> Any:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            if self._http is not None:
                answer = await self._http.request(method, url, headers=headers, **options)
            else:
                async with httpx.AsyncClient(timeout=15) as http:
                    answer = await http.request(method, url, headers=headers, **options)
            if answer.is_success:
                return answer.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OAuthError(error, f"{self.name}: {type(exc).__name__}", 502) from None
        raise OAuthError(error, f"{self.name}: HTTP {answer.status_code}")


class GoogleStrategy(GenericOAuthStrategy):
    """Sign in with Google.  ``profile.id`` is Google's ``sub``: it never changes, the address can."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        callback_url: str,
        find_or_create_user: FindOrCreateUser,
        scope: str | list[str] = "openid email profile",
        additional_auth_params: Mapping[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(
            name="google",
            client_id=client_id,
            client_secret=client_secret,
            authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            user_info_url="https://openidconnect.googleapis.com/v1/userinfo",
            callback_url=callback_url,
            find_or_create_user=find_or_create_user,
            scope=scope,
            additional_auth_params=additional_auth_params,
            http_client=http_client,
        )


class GithubStrategy(GenericOAuthStrategy):
    """Sign in with GitHub.  The address is the primary one of ``/user/emails``, with its verified flag."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        callback_url: str,
        find_or_create_user: FindOrCreateUser,
        scope: str | list[str] = "read:user user:email",
        additional_auth_params: Mapping[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(
            name="github",
            client_id=client_id,
            client_secret=client_secret,
            authorization_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
            user_info_url="https://api.github.com/user",
            callback_url=callback_url,
            find_or_create_user=find_or_create_user,
            scope=scope,
            additional_auth_params=additional_auth_params,
            http_client=http_client,
        )

    async def get_user_profile(self, access_token: str) -> OAuthProfile:
        user = await super().get_user_profile(access_token)
        emails = await self._json(
            "GET", "https://api.github.com/user/emails", "OAUTH_PROFILE_FAILED", token=access_token
        )
        primary = next((e for e in emails if isinstance(e, dict) and e.get("primary")), {}) if isinstance(emails, list) else {}
        return OAuthProfile(
            provider=self.name,
            id=user.id,
            email=str(primary.get("email") or ""),
            email_verified=primary.get("verified") is True,
            name=user.name or user.raw.get("login"),
            picture=user.raw.get("avatar_url"),
            raw=user.raw,
        )


# ---------------------------------------------------------------------------
# State and PKCE, kept in a cookie of the browser that started the login
# ---------------------------------------------------------------------------


def _state_key(secret: str) -> bytes:
    """A key of its own, so that a state can never pass for an access token."""
    return hmac.new(secret.encode(), b"awesome-python-auth/oauth-state", hashlib.sha256).digest()


def start_login(strategy: GenericOAuthStrategy, secret: str, now: float) -> tuple[str, str]:
    """Return ``(authorization_url, cookie_value)``."""
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    cookie = jwt.encode(
        {"provider": strategy.name, "state": state, "verifier": verifier, "exp": int(now) + STATE_TTL_SECONDS},
        _state_key(secret),
        algorithm="HS256",
    )
    return strategy.get_authorization_url(state, challenge), cookie


def check_login(strategy: GenericOAuthStrategy, secret: str, cookie: str | None, state: str | None) -> str:
    """Return the PKCE verifier when *state* comes from the login this browser started; raise otherwise."""
    try:
        pending = jwt.decode(cookie or "", _state_key(secret), algorithms=["HS256"], options={"require": ["exp"]})
    except jwt.PyJWTError:
        raise OAuthError("INVALID_OAUTH_STATE", "Invalid or expired OAuth state", 400) from None
    if pending.get("provider") != strategy.name or not hmac.compare_digest(
        str(pending.get("state")).encode(), (state or "").encode()
    ):
        raise OAuthError("INVALID_OAUTH_STATE", "Invalid or expired OAuth state", 400)
    return pending["verifier"]


__all__ = [
    "FindOrCreateUser",
    "GenericOAuthStrategy",
    "GithubStrategy",
    "GoogleStrategy",
    "OAuthError",
    "OAuthProfile",
    "OAuthTokens",
]
