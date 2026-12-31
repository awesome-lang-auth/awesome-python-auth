"""Tests for the Google, GitHub and generic OAuth strategies, against a fake provider."""

import base64
import hashlib
import logging
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from awesome_python_auth import (
    AuthConfig,
    AuthConfigurator,
    GenericOAuthStrategy,
    GithubStrategy,
    GoogleStrategy,
    InMemoryUserStore,
    OAuthProfile,
    StoredUser,
)

SECRET = "a-secret-that-is-long-enough-for-hs256"
CALLBACK = "http://testserver/auth/oauth/google/callback"


class Provider:
    """Answers as Google and GitHub do, and checks the PKCE verifier."""

    def __init__(self):
        self.user = {"sub": "g-1", "email": "ada@example.com", "email_verified": True, "name": "Ada"}
        self.challenge = None
        self.token_answer = None
        self.calls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url)
        if "token" in url:
            if self.token_answer:
                return self.token_answer
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            digest = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest())
            if form["code"] != "good" or digest.rstrip(b"=").decode() != self.challenge:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"access_token": "provider-token", "refresh_token": "provider-refresh"})
        assert request.headers["authorization"] == "Bearer provider-token"
        if url.endswith("/user/emails"):
            return httpx.Response(200, json=[
                {"email": "old@example.com", "primary": False, "verified": True},
                {"email": "ada@example.com", "primary": True, "verified": True},
            ])
        return httpx.Response(200, json=self.user)


@pytest.fixture
def provider():
    return Provider()


def build(provider, *, strategy=GoogleStrategy, find=None, prefix=None, **options):
    store = InMemoryUserStore()
    seen: list[OAuthProfile] = []

    async def find_or_create(profile):
        seen.append(profile)
        return await store.create(StoredUser(email=profile.email, name=profile.name))

    login = strategy(
        client_id="client",
        client_secret="client-secret",
        callback_url=CALLBACK,
        find_or_create_user=find or find_or_create,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(provider)),
    )
    config = AuthConfig(
        access_token_secret=SECRET, cookie_secure=bool(prefix), cookie_prefix=prefix, oauth_strategies=[login], **options
    )
    app = FastAPI()
    app.include_router(AuthConfigurator(config, store).router())
    base = "https://testserver" if prefix else "http://testserver"
    return TestClient(app, base_url=base, follow_redirects=False), seen


def start(client, provider, name="google"):
    resp = client.get(f"/auth/oauth/{name}")
    assert resp.status_code == 302
    query = {k: v[0] for k, v in parse_qs(urlsplit(resp.headers["location"]).query).items()}
    provider.challenge = query["code_challenge"]
    return resp, query


def test_google_login(provider):
    client, seen = build(provider)
    resp, query = start(client, provider)
    assert resp.headers["location"].startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert query["redirect_uri"] == CALLBACK
    assert query["scope"] == "openid email profile"
    assert query["code_challenge_method"] == "S256"
    assert "HttpOnly" in resp.headers["set-cookie"] and "SameSite=lax" in resp.headers["set-cookie"]

    done = client.get("/auth/oauth/google/callback", params={"code": "good", "state": query["state"]})
    assert (done.status_code, done.headers["location"]) == (302, "/")
    assert "oauth-state" not in client.cookies
    assert client.get("/auth/me").json()["email"] == "ada@example.com"
    assert (seen[0].provider, seen[0].id, seen[0].email_verified) == ("google", "g-1", True)


def test_github_uses_the_primary_verified_address(provider):
    provider.user = {"id": 7, "login": "ada", "name": None, "email": None, "avatar_url": "https://example.com/a.png"}
    client, seen = build(provider, strategy=GithubStrategy)
    _, query = start(client, provider, "github")
    assert client.get(f"/auth/oauth/github/callback?code=good&state={query['state']}").headers["location"] == "/"
    assert (seen[0].id, seen[0].email, seen[0].email_verified, seen[0].name) == ("7", "ada@example.com", True, "ada")


def test_host_prefixed_cookie(provider):
    client, _ = build(provider, prefix="__Host-")
    resp, query = start(client, provider)
    assert resp.headers["set-cookie"].startswith("__Host-oauth-state=")
    assert "Secure" in resp.headers["set-cookie"] and "Path=/" in resp.headers["set-cookie"]
    assert client.get(f"/auth/oauth/google/callback?code=good&state={query['state']}").headers["location"] == "/"


def _refused(resp, code, status):
    assert (resp.status_code, resp.json()["code"]) == (status, code)
    assert "access-token" not in resp.cookies


def test_state_belongs_to_one_browser_and_one_use(provider):
    client, seen = build(provider)
    _, query = start(client, provider)
    callback = f"/auth/oauth/google/callback?code=good&state={query['state']}"
    other = TestClient(client.app, follow_redirects=False)
    _refused(other.get(callback), "INVALID_OAUTH_STATE", 400)
    _refused(client.get("/auth/oauth/google/callback?code=good&state=other"), "INVALID_OAUTH_STATE", 400)
    _refused(client.get(callback), "INVALID_OAUTH_STATE", 400)  # the failed try used the cookie up
    assert not seen and not provider.calls


def test_expired_state(provider, monkeypatch):
    import awesome_python_auth.router as router

    client, _ = build(provider)
    real = router.time.time
    with monkeypatch.context() as earlier:
        earlier.setattr(router.time, "time", lambda: real() - 601)
        _, query = start(client, provider)
    # The browser would have dropped it: send it by hand, as someone who kept it would.
    _refused(client.get(f"/auth/oauth/google/callback?code=good&state={query['state']}"), "INVALID_OAUTH_STATE", 400)


def test_state_signed_with_the_wrong_key(provider):
    client, _ = build(provider)
    forged = jwt.encode({"provider": "google", "state": "s", "verifier": "v", "exp": 9999999999}, SECRET, algorithm="HS256")
    client.cookies.set("oauth-state", forged)  # signed with the token secret, not with the state's own key
    _refused(client.get("/auth/oauth/google/callback?code=good&state=s"), "INVALID_OAUTH_STATE", 400)


def test_state_cookie_is_not_an_access_token(provider):
    client, _ = build(provider)
    start(client, provider)
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {client.cookies['oauth-state']}"}).status_code == 401


def test_refused_by_the_application(provider):
    async def nobody(_profile):
        return None

    client, _ = build(provider, find=nobody)
    _, query = start(client, provider)
    _refused(client.get(f"/auth/oauth/google/callback?code=good&state={query['state']}"), "OAUTH_ACCESS_DENIED", 403)


def test_errors_go_to_the_page(provider):
    client, _ = build(provider, oauth_error_redirect="/login?from=google")
    _, query = start(client, provider)
    resp = client.get(f"/auth/oauth/google/callback?error=access_denied&state={query['state']}")
    assert resp.headers["location"] == "/login?from=google&error=OAUTH_ACCESS_DENIED"


@pytest.mark.parametrize("answer", [
    httpx.Response(400, json={"error": "invalid_grant", "echo": "client-secret"}),
    httpx.Response(200, json={"error": "bad_verification_code"}),
    httpx.Response(200, text="not json"),
])
def test_failed_exchange_leaks_nothing(provider, answer, caplog):
    provider.token_answer = answer
    client, _ = build(provider)
    _, query = start(client, provider)
    with caplog.at_level(logging.DEBUG, logger="awesome_python_auth"):
        resp = client.get(f"/auth/oauth/google/callback?code=good&state={query['state']}")
    assert resp.json()["code"] == "OAUTH_TOKEN_EXCHANGE_FAILED"
    assert "client-secret" not in resp.text + caplog.text


def test_hooks_still_serve_other_providers(provider):
    async def on_oauth_start(name, _request):
        return f"https://oauth.example/{name}"

    client, _ = build(provider, on_oauth_start=on_oauth_start)
    assert client.get("/auth/oauth/other").headers["location"] == "https://oauth.example/other"
    assert client.get("/auth/oauth/other/callback").status_code == 404


def test_ui_config_shows_the_button(provider):
    client, _ = build(provider)
    features = client.get("/auth/ui/config").json()["features"]
    assert (features["google"], features["github"]) == (True, False)


def test_configuration_errors():
    async def find(_profile):
        return None

    with pytest.raises(ValueError):
        GoogleStrategy(client_id="", client_secret="", callback_url=CALLBACK, find_or_create_user=find)
    strategy = GoogleStrategy(client_id="a", client_secret="b", callback_url=CALLBACK, find_or_create_user=find)
    with pytest.raises(ValueError):
        AuthConfigurator(AuthConfig(oauth_strategies=[strategy]), InMemoryUserStore()).router()


def test_generic_map_profile(provider):
    provider.user = {"uuid": "x-9", "mail": "ada@example.com"}

    def strategy(**options):
        return GenericOAuthStrategy(
            name="google",
            authorization_url="https://id.example/authorize",
            token_url="https://id.example/token",
            user_info_url="https://id.example/me",
            map_profile=lambda raw: OAuthProfile(provider="example", id=raw["uuid"], email=raw["mail"]),
            **options,
        )

    client, seen = build(provider, strategy=strategy)
    _, query = start(client, provider)
    client.get(f"/auth/oauth/google/callback?code=good&state={query['state']}")
    assert (seen[0].id, seen[0].email_verified) == ("x-9", False)
