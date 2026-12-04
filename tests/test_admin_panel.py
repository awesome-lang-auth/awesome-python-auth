"""Tests for the admin panel served by build_admin_router (issue #20).

The panel (``admin.html`` + ``admin.js`` + ``admin.css``) must work when the
router is mounted under a non-trivial prefix: the assets are served by the
router, the runtime configuration read by ``admin.js`` is injected into the
page, and the session-based sign-in posts to ``<prefix>/login``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi import FastAPI

import awesome_python_auth
from httpx import ASGITransport, AsyncClient

from awesome_python_auth import (
    AuthConfig,
    AuthConfigurator,
    InMemoryApiKeyStore,
    InMemoryLinkedAccountsStore,
    InMemoryRolesPermissionsStore,
    InMemoryTenantStore,
    InMemoryUserStore,
    InMemoryWebhookStore,
)
from awesome_python_auth.admin_router import build_admin_router
from awesome_python_auth.jwt_utils import create_access_token
from awesome_python_auth.models import InMemorySettingsStore, StoredUser
from awesome_python_auth.password_utils import hash_password

PREFIX = "/auth/admin"
# The installed package's assets, so the tests also hold against a wheel install.
ASSETS = Path(awesome_python_auth.__file__).resolve().parent / "ui_assets"
SECRET = "a-very-long-secret-that-is-at-least-32-chars!"
ADMIN_EMAIL = "admin@example.com"
USER_EMAIL = "user@example.com"
PASSWORD = "correct horse battery staple"

# Exactly the keys admin.js reads from window.__ADMIN_CONFIG__.
CONFIG_KEYS = {
    "base",
    "sessionBased",
    "featSessions",
    "featRoles",
    "featMetadata",
    "featTenants",
    "feat2faPolicy",
    "featControl",
    "featLinkedAccounts",
    "featApiKeys",
    "featWebhooks",
    "featTemplates",
    "featUpload",
    "uploadBaseUrl",
}

_CONFIG_RE = re.compile(r"window\.__ADMIN_CONFIG__\s*=\s*(\{.*?\});\s*</script>", re.S)


def _make_app(*, access_policy: str = "is-admin-flag", base_url: str | None = None, **stores):
    user_store = InMemoryUserStore()
    config = AuthConfig(access_token_secret=SECRET)
    auth = AuthConfigurator(config, user_store)
    app = FastAPI()
    app.include_router(auth.router())
    kwargs = dict(stores)
    if base_url is not None:
        kwargs["base_url"] = base_url
    app.include_router(
        build_admin_router(
            config=config,
            user_store=user_store,
            access_policy=access_policy,
            **kwargs,
        ),
        prefix=PREFIX,
    )
    return app, user_store, config


def _client(app: FastAPI) -> AsyncClient:
    # https: the auth cookies are Secure by default (AuthConfig.cookie_secure).
    return AsyncClient(transport=ASGITransport(app=app), base_url="https://test")


async def _create_user(user_store, email: str, *, is_admin: bool, totp: bool = False) -> StoredUser:
    user = StoredUser(
        email=email,
        hashed_password=hash_password(PASSWORD),
        is_admin=is_admin,
        is_totp_enabled=totp,
    )
    await user_store.create(user)
    return user


def _token_for(user: StoredUser, config) -> str:
    return create_access_token(user.to_auth_user().to_jwt_payload(), config.access_token_secret, 900)


def _injected_config(html: str) -> dict:
    match = _CONFIG_RE.search(html)
    assert match, "window.__ADMIN_CONFIG__ assignment not found"
    return json.loads(match.group(1))


# ---------------------------------------------------------------------------
# a. Static assets
# ---------------------------------------------------------------------------


class TestAdminAssets:
    @pytest.mark.asyncio
    async def test_admin_js_is_served_without_auth(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            r = await client.get(f"{PREFIX}/assets/admin.js")
        assert r.status_code == 200
        assert "javascript" in r.headers["content-type"]
        assert r.content == (ASSETS / "admin.js").read_bytes()

    @pytest.mark.asyncio
    async def test_admin_css_is_served_without_auth(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            r = await client.get(f"{PREFIX}/assets/admin.css")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/css")
        assert r.content == (ASSETS / "admin.css").read_bytes()

    @pytest.mark.asyncio
    async def test_no_other_asset_is_served(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            r1 = await client.get(f"{PREFIX}/assets/admin.html")
            r2 = await client.get(f"{PREFIX}/assets/..%2Fadmin_router.py")
        assert r1.status_code == 404
        assert r2.status_code == 404


# ---------------------------------------------------------------------------
# b. Page and injected configuration
# ---------------------------------------------------------------------------


class TestAdminPageConfig:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", [PREFIX, PREFIX + "/"])
    async def test_page_references_absolute_assets_and_injects_config(self, path):
        app, *_ = _make_app()
        async with _client(app) as client:
            r = await client.get(path)
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/html")
        html = r.text
        assert f'href="{PREFIX}/assets/admin.css"' in html
        assert f'src="{PREFIX}/assets/admin.js"' in html
        assert "apiBase" not in html
        cfg = _injected_config(html)
        assert set(cfg) == CONFIG_KEYS
        assert cfg["base"] == PREFIX
        assert cfg["sessionBased"] is True

    @pytest.mark.asyncio
    async def test_feature_flags_off_without_stores(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            cfg = _injected_config((await client.get(PREFIX)).text)
        for key in CONFIG_KEYS - {"base", "sessionBased", "uploadBaseUrl"}:
            assert cfg[key] is False, key
        assert cfg["uploadBaseUrl"] == ""

    @pytest.mark.asyncio
    async def test_feature_flags_follow_stores_with_python_endpoints(self):
        app, *_ = _make_app(
            session_store=InMemoryUserStore(),
            rbac_store=InMemoryRolesPermissionsStore(),
            tenant_store=InMemoryTenantStore(),
            linked_accounts_store=InMemoryLinkedAccountsStore(),
            settings_store=InMemorySettingsStore(),
            api_key_store=InMemoryApiKeyStore(),
            webhook_store=InMemoryWebhookStore(),
        )
        async with _client(app) as client:
            cfg = _injected_config((await client.get(PREFIX)).text)
        # Tabs whose admin.js calls all have a Python endpoint.
        assert cfg["featSessions"] is True
        assert cfg["featRoles"] is True
        assert cfg["featTenants"] is True
        assert cfg["featLinkedAccounts"] is True
        # Tabs that call endpoints this router does not provide stay hidden.
        assert cfg["featControl"] is False  # PATCH /api/settings/ui
        assert cfg["featApiKeys"] is False  # POST /api/api-keys, DELETE .../revoke
        assert cfg["featWebhooks"] is False  # POST/PATCH/DELETE /api/webhooks
        assert cfg["featMetadata"] is False
        assert cfg["feat2faPolicy"] is False
        assert cfg["featTemplates"] is False
        assert cfg["featUpload"] is False

    @pytest.mark.asyncio
    async def test_explicit_base_url(self):
        app, *_ = _make_app(base_url="/proxied/admin/")
        async with _client(app) as client:
            html = (await client.get(PREFIX)).text
        assert _injected_config(html)["base"] == "/proxied/admin"
        assert 'src="/proxied/admin/assets/admin.js"' in html

    @pytest.mark.asyncio
    async def test_config_is_safe_inside_script(self):
        app, *_ = _make_app(base_url="/x</script><script>alert(1)</script>")
        async with _client(app) as client:
            html = (await client.get(PREFIX)).text
        assert "</script><script>alert(1)" not in html
        assert _injected_config(html)["base"] == "/x</script><script>alert(1)</script>"

    def test_missing_marker_fails_loudly(self):
        from awesome_python_auth.admin_router import _render_admin_html

        with pytest.raises(RuntimeError):
            _render_admin_html("<html><body>no markers</body></html>", base="/a", config={}, show_login=True)


# ---------------------------------------------------------------------------
# c. Login block
# ---------------------------------------------------------------------------


class TestAdminPageLoginBlock:
    @pytest.mark.asyncio
    async def test_login_block_without_session(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            r = await client.get(PREFIX)
        assert r.status_code == 200
        assert 'id="login"' in r.text

    @pytest.mark.asyncio
    async def test_no_login_block_for_admin_session(self):
        app, user_store, config = _make_app()
        admin = await _create_user(user_store, ADMIN_EMAIL, is_admin=True)
        async with _client(app) as client:
            client.cookies.set("access-token", _token_for(admin, config))
            r = await client.get(PREFIX)
        assert r.status_code == 200
        assert 'id="login"' not in r.text
        assert 'id="app"' in r.text

    @pytest.mark.asyncio
    async def test_login_block_for_non_admin_session(self):
        app, user_store, config = _make_app()
        user = await _create_user(user_store, USER_EMAIL, is_admin=False)
        async with _client(app) as client:
            client.cookies.set("access-token", _token_for(user, config))
            r = await client.get(PREFIX)
        assert r.status_code == 200
        assert 'id="login"' in r.text

    @pytest.mark.asyncio
    async def test_login_block_for_invalid_token(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            client.cookies.set("access-token", "not-a-jwt")
            r = await client.get(PREFIX)
        assert r.status_code == 200
        assert 'id="login"' in r.text


# ---------------------------------------------------------------------------
# d. Session login / logout
# ---------------------------------------------------------------------------


class TestAdminSessionLogin:
    @pytest.mark.asyncio
    async def test_admin_login_sets_main_auth_cookies(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True)
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL, "password": PASSWORD})
            assert 200 <= r.status_code < 300
            assert "access-token" in r.cookies
            assert "refresh-token" in r.cookies
            set_cookie = r.headers.get_list("set-cookie")
            access = next(c for c in set_cookie if c.startswith("access-token="))
            assert "HttpOnly" in access
            assert "Secure" in access
            assert "Path=/" in access
            r2 = await client.get(f"{PREFIX}/api/users")
            assert r2.status_code == 200
            page = await client.get(PREFIX)
            assert 'id="login"' not in page.text
        assert await user_store.count_active_sessions() == 1

    @pytest.mark.asyncio
    async def test_admin_login_cookies_match_main_login(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True)

        def _attrs(resp):
            out = {}
            for c in resp.headers.get_list("set-cookie"):
                name, rest = c.split("=", 1)
                out[name] = sorted(p.strip().split("=")[0].lower() for p in rest.split(";")[1:])
            return out

        async with _client(app) as client:
            main = await client.post("/auth/login", json={"email": ADMIN_EMAIL, "password": PASSWORD})
        async with _client(app) as client:
            admin = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL, "password": PASSWORD})
        assert main.status_code == 200
        assert _attrs(admin) == _attrs(main)

    @pytest.mark.asyncio
    async def test_wrong_password_returns_401_json_error(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True)
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL, "password": "wrong"})
        assert r.status_code == 401
        assert isinstance(r.json().get("error"), str)
        assert "access-token" not in r.cookies

    @pytest.mark.asyncio
    async def test_missing_fields_return_400_json_error(self):
        app, *_ = _make_app()
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL})
            r2 = await client.post(f"{PREFIX}/login", content=b"not json", headers={"content-type": "application/json"})
        assert r.status_code == 400
        assert isinstance(r.json().get("error"), str)
        assert r2.status_code == 400
        assert isinstance(r2.json().get("error"), str)

    @pytest.mark.asyncio
    async def test_non_json_body_is_refused_like_main_login(self):
        # A cross-site form can post a JSON-looking body as text/plain without
        # a CORS preflight; the main login refuses it, so must the panel.
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True)
        body = json.dumps({"email": ADMIN_EMAIL, "password": PASSWORD}).encode()
        async with _client(app) as client:
            main = await client.post("/auth/login", content=body, headers={"content-type": "text/plain"})
            r = await client.post(f"{PREFIX}/login", content=body, headers={"content-type": "text/plain"})
        assert main.status_code >= 400
        assert r.status_code == 400
        assert isinstance(r.json().get("error"), str)
        assert "access-token" not in r.cookies
        assert await user_store.count_active_sessions() == 0

    @pytest.mark.asyncio
    async def test_non_admin_login_returns_403_without_session(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, USER_EMAIL, is_admin=False)
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": USER_EMAIL, "password": PASSWORD})
            assert r.status_code == 403
            assert isinstance(r.json().get("error"), str)
            assert "access-token" not in r.cookies
            assert "refresh-token" not in r.cookies
            assert not client.cookies.get("access-token")
            r2 = await client.get(f"{PREFIX}/api/users")
            assert r2.status_code == 401
        assert await user_store.count_active_sessions() == 0

    @pytest.mark.asyncio
    async def test_totp_user_is_refused_without_session(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True, totp=True)
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL, "password": PASSWORD})
        assert r.status_code == 403
        assert isinstance(r.json().get("error"), str)
        assert "access-token" not in r.cookies
        assert await user_store.count_active_sessions() == 0

    @pytest.mark.asyncio
    async def test_logout_clears_cookies_and_revokes_session(self):
        app, user_store, _ = _make_app()
        await _create_user(user_store, ADMIN_EMAIL, is_admin=True)
        async with _client(app) as client:
            r = await client.post(f"{PREFIX}/login", json={"email": ADMIN_EMAIL, "password": PASSWORD})
            assert 200 <= r.status_code < 300
            assert await user_store.count_active_sessions() == 1
            out = await client.post(f"{PREFIX}/logout")
            assert 200 <= out.status_code < 300
            cleared = out.headers.get_list("set-cookie")
            assert any(c.startswith('access-token=""') or c.startswith("access-token=;") for c in cleared)
            assert any(c.startswith('refresh-token=""') or c.startswith("refresh-token=;") for c in cleared)
            r2 = await client.get(f"{PREFIX}/api/users")
            assert r2.status_code == 401
            page = await client.get(PREFIX)
            assert 'id="login"' in page.text
        assert await user_store.count_active_sessions() == 0
