"""Tests for the OAuth 2.1 Authorization Server, SQLite store, consent UI, and MCP adapter."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from awesome_python_auth import (
    AuthConfig,
    AuthConfigurator,
    AuthEventBus,
    AuthEventNames,
    AwesomeAuthMcpOAuthProvider,
    CsrfMiddleware,
    IdProviderConfig,
    InMemoryOAuth2ServerStore,
    InMemoryUserStore,
    OAuth2ServerConfig,
    OAuth2ServerService,
    SqliteOAuth2ServerStore,
    mount_oauth2_server,
    mount_ui,
    require_oauth2_scopes,
)
from awesome_python_auth.idp import JwksService
from awesome_python_auth.models import StoredUser
from awesome_python_auth.password_utils import hash_password


def _make_pkce() -> tuple[str, str]:
    verifier = "verifier-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJK"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _build_test_app(
    *,
    store=None,
    issue_jwt: bool = False,
    event_bus: AuthEventBus | None = None,
    allow_dcr: bool = True,
    allow_plain_pkce: bool = False,
) -> tuple[FastAPI, OAuth2ServerService, InMemoryUserStore]:
    user_store = InMemoryUserStore()
    idp_cfg = None
    if issue_jwt:
        priv, pub = JwksService.generate_keypair()
        idp_cfg = IdProviderConfig(
            enabled=True,
            private_key=priv,
            public_key=pub,
            issuer="https://auth.example.com",
        )
    auth_cfg = AuthConfig(
        api_prefix="/auth",
        access_token_secret="test-secret-key-0123456789abcdef",
        cookie_secure=False,
    )
    app = FastAPI()
    app.add_middleware(CsrfMiddleware, api_prefix="/auth", cookie_secure=False)
    app.include_router(AuthConfigurator(auth_cfg, user_store).router())
    mount_ui(app, auth_cfg)

    oauth_cfg = OAuth2ServerConfig(
        enabled=True,
        issuer="https://auth.example.com",
        oauth_prefix="/oauth2",
        resource_urls=["https://mcp.example.com/mcp"],
        supported_scopes=["openid", "profile", "email", "mcp:tools", "mcp:admin"],
        default_scopes=["mcp:tools"],
        allow_dynamic_client_registration=allow_dcr,
        allow_plain_pkce=allow_plain_pkce,
        issue_jwt_access_tokens=issue_jwt,
    )
    svc = OAuth2ServerService(
        oauth_cfg,
        store=store or InMemoryOAuth2ServerStore(),
        api_prefix="/auth",
        event_bus=event_bus,
        id_provider=idp_cfg,
    )
    mount_oauth2_server(app, svc)

    @app.get("/protected/tools")
    async def protected_tools(
        tok=Depends(require_oauth2_scopes(svc, ["mcp:tools"])),
    ):
        return {"ok": True, "sub": tok.user_id, "scopes": tok.scopes}

    @app.get("/protected/admin")
    async def protected_admin(
        tok=Depends(require_oauth2_scopes(svc, ["mcp:admin"])),
    ):
        return {"ok": True, "sub": tok.user_id}

    return app, svc, user_store


async def _seed_user(user_store: InMemoryUserStore) -> StoredUser:
    user = StoredUser(
        id="user-1",
        email="alice@example.com",
        hashed_password=hash_password("StrongPass!123"),
        is_email_verified=True,
    )
    await user_store.create(user)
    return user


def _login_user(client: TestClient, email: str = "alice@example.com", password: str = "StrongPass!123") -> None:
    r = client.post(
        "/auth/login",
        json={"email": email, "password": password},
        headers={"X-Auth-Strategy": "bearer"},
    )
    assert r.status_code == 200, r.text
    token = r.json()["accessToken"]
    client.headers["Authorization"] = f"Bearer {token}"


class TestOAuth2DiscoveryAndRegistration:
    def test_discovery_metadata_rfc8414_and_rfc9728(self):
        app, _, _ = _build_test_app()
        client = TestClient(app)

        r_as = client.get("/.well-known/oauth-authorization-server")
        assert r_as.status_code == 200
        as_meta = r_as.json()
        assert as_meta["issuer"] == "https://auth.example.com"
        assert as_meta["authorization_endpoint"] == "https://auth.example.com/oauth2/authorize"
        assert as_meta["token_endpoint"] == "https://auth.example.com/oauth2/token"
        assert as_meta["registration_endpoint"] == "https://auth.example.com/oauth2/register"
        assert as_meta["revocation_endpoint"] == "https://auth.example.com/oauth2/revoke"
        assert as_meta["introspection_endpoint"] == "https://auth.example.com/oauth2/introspect"
        assert as_meta["code_challenge_methods_supported"] == ["S256"]

        r_pr = client.get("/.well-known/oauth-protected-resource")
        assert r_pr.status_code == 200
        assert r_pr.json()["resource"] == "https://mcp.example.com/mcp"
        assert r_pr.json()["authorization_servers"] == ["https://auth.example.com"]

        r_sub = client.get("/.well-known/oauth-protected-resource/mcp")
        assert r_sub.status_code == 200
        assert r_sub.json()["resource"] == "https://auth.example.com/mcp"

    def test_dynamic_client_registration_and_validation(self):
        bus = AuthEventBus()
        events: list[str] = []
        bus.on_event("*", lambda p: events.append(p["event"]))
        app, _, _ = _build_test_app(event_bus=bus)
        client = TestClient(app)

        # Public client
        r_pub = client.post(
            "/oauth2/register",
            json={
                "client_name": "Gemini Connector",
                "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert r_pub.status_code == 201
        pub = r_pub.json()
        assert pub["client_id"].startswith("cli_")
        assert "client_secret" not in pub
        assert AuthEventNames.OAUTH2_CLIENT_REGISTERED in events

        # Confidential client
        r_conf = client.post(
            "/oauth2/register",
            json={
                "client_name": "Backend Client",
                "redirect_uris": ["http://localhost:3000/callback"],
                "token_endpoint_auth_method": "client_secret_basic",
            },
        )
        assert r_conf.status_code == 201
        assert r_conf.json()["client_secret"].startswith("cs_")

        # Disallowed scheme rejected
        r_bad = client.post(
            "/oauth2/register",
            json={"redirect_uris": ["javascript:alert(1)"]},
        )
        assert r_bad.status_code == 400
        assert r_bad.json()["error"] == "invalid_redirect_uri"

    def test_dcr_disabled_returns_403(self):
        app, _, _ = _build_test_app(allow_dcr=False)
        client = TestClient(app)
        r = client.post("/oauth2/register", json={"redirect_uris": ["https://app.example.com/cb"]})
        assert r.status_code == 403
        assert r.json()["error"] == "access_denied"


class TestOAuth2FullFlowsAndSecurity:
    @pytest.mark.asyncio
    async def test_e2e_pkce_flow_rotation_replay_detection_revoke_and_introspect(self):
        bus = AuthEventBus()
        events: list[str] = []
        bus.on_event("*", lambda p: events.append(p["event"]))
        app, svc, user_store = _build_test_app(event_bus=bus)
        await _seed_user(user_store)
        client = TestClient(app)

        # 1. Register client
        r_reg = client.post(
            "/oauth2/register",
            json={
                "client_name": "Claude MCP",
                "redirect_uris": ["https://claude.ai/api/mcp/callback"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp:tools",
            },
        )
        assert r_reg.status_code == 201
        client_id = r_reg.json()["client_id"]

        # 2. Reject plain PKCE when disabled
        verifier, challenge = _make_pkce()
        r_plain = client.get(
            "/oauth2/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "response_type": "code",
                "code_challenge": verifier,
                "code_challenge_method": "plain",
            },
            follow_redirects=False,
        )
        assert r_plain.status_code == 400
        assert r_plain.json()["error"] == "invalid_request"

        # 3. Start valid PKCE S256 authorization
        r_auth = client.get(
            "/oauth2/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "response_type": "code",
                "scope": "mcp:tools",
                "state": "xyz123",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": "https://mcp.example.com/mcp",
            },
            follow_redirects=False,
        )
        assert r_auth.status_code == 302
        location = r_auth.headers["location"]
        assert "/auth/ui/oauth-consent" in location
        req_id = parse_qs(urlparse(location).query)["request_id"][0]

        # 4. Consent API requires auth
        r_unauth_c = client.get(f"/oauth2/consent/{req_id}")
        assert r_unauth_c.status_code == 401

        # 5. Log in user and fetch/approve consent
        _login_user(client)
        r_info = client.get(f"/oauth2/consent/{req_id}")
        assert r_info.status_code == 200
        assert r_info.json()["client"]["clientName"] == "Claude MCP"
        assert r_info.json()["scopes"] == ["mcp:tools"]

        r_approve = client.post(
            f"/oauth2/consent/{req_id}",
            json={"decision": "approve", "scopes": ["mcp:tools"]},
        )
        assert r_approve.status_code == 200
        redirect_url = r_approve.json()["redirectUrl"]
        parsed = urlparse(redirect_url)
        qs = parse_qs(parsed.query)
        assert qs["state"] == ["xyz123"]
        code = qs["code"][0]

        # 6. Wrong PKCE verifier fails (and consumes the one-time code)
        r_bad_v = client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "code_verifier": "wrong-verifier-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEF",
            },
        )
        assert r_bad_v.status_code == 400
        assert r_bad_v.json()["error"] == "invalid_grant"

        # 7. Do a fresh authorize+approve and exchange with correct verifier
        _, consent_url = await svc.create_authorization_request(
            client_id=client_id,
            redirect_uri="https://claude.ai/api/mcp/callback",
            scope="mcp:tools",
            state="ok-state",
            code_challenge=challenge,
            code_challenge_method="S256",
            resource="https://mcp.example.com/mcp",
        )
        req_id2 = parse_qs(urlparse(consent_url).query)["request_id"][0]
        r_app2 = client.post(f"/oauth2/consent/{req_id2}", json={"decision": "approve"})
        code2 = parse_qs(urlparse(r_app2.json()["redirectUrl"]).query)["code"][0]

        r_tok = client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "code_verifier": verifier,
            },
        )
        assert r_tok.status_code == 200, r_tok.text
        tok_data = r_tok.json()
        access_token = tok_data["access_token"]
        refresh_token = tok_data["refresh_token"]
        assert tok_data["token_type"] == "Bearer"
        assert tok_data["scope"] == "mcp:tools"

        # 8. Code reuse blocked
        r_reuse = client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "code_verifier": verifier,
            },
        )
        assert r_reuse.status_code == 400

        # 9. Protected resource checks (401 with resource_metadata, 200 ok, 403 insufficient scope)
        anon_client = TestClient(app)
        r_401 = anon_client.get("/protected/tools")
        assert r_401.status_code == 401
        assert "resource_metadata=" in r_401.headers["www-authenticate"]

        r_ok = anon_client.get(
            "/protected/tools",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["sub"] == "user-1"

        r_403 = anon_client.get(
            "/protected/admin",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert r_403.status_code == 403
        assert "insufficient_scope" in r_403.headers["www-authenticate"]

        # 10. Introspect active token
        r_intro = anon_client.post(
            "/oauth2/introspect",
            data={"token": access_token},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert r_intro.status_code == 200
        assert r_intro.json()["active"] is True
        assert r_intro.json()["sub"] == "user-1"

        # 11. Refresh token rotation
        r_ref = anon_client.post(
            "/oauth2/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
            },
        )
        assert r_ref.status_code == 200
        new_access = r_ref.json()["access_token"]
        new_refresh = r_ref.json()["refresh_token"]
        assert new_refresh != refresh_token

        # 12. Replay detection: reusing the old rotated refresh token revokes the entire family!
        r_replay = anon_client.post(
            "/oauth2/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
            },
        )
        assert r_replay.status_code == 400
        assert "reuse" in r_replay.json()["error_description"].lower()

        # New access token in the same family is now revoked too
        r_after_replay = anon_client.get(
            "/protected/tools",
            headers={"Authorization": f"Bearer {new_access}"},
        )
        assert r_after_replay.status_code == 401

        # 13. Revoke RFC 7009 on a fresh active token (tolerates empty client_secret for public clients)
        _, consent_url3 = await svc.create_authorization_request(
            client_id=client_id,
            redirect_uri="https://claude.ai/api/mcp/callback",
            scope="mcp:tools",
            state="rev-state",
            code_challenge=challenge,
            code_challenge_method="S256",
            resource="https://mcp.example.com/mcp",
        )
        req_id3 = parse_qs(urlparse(consent_url3).query)["request_id"][0]
        r_app3 = client.post(f"/oauth2/consent/{req_id3}", json={"decision": "approve"})
        code3 = parse_qs(urlparse(r_app3.json()["redirectUrl"]).query)["code"][0]
        fresh_access = anon_client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code3,
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/callback",
                "code_verifier": verifier,
            },
        ).json()["access_token"]
        r_rev = anon_client.post(
            "/oauth2/revoke",
            data={"token": fresh_access, "client_id": client_id, "client_secret": ""},
        )
        assert r_rev.status_code == 200
        assert anon_client.get(
            "/protected/tools",
            headers={"Authorization": f"Bearer {fresh_access}"},
        ).status_code == 401

        # 14. Events emitted (both replay family revocation and explicit RFC 7009 revocation)
        assert AuthEventNames.OAUTH2_AUTHORIZATION_APPROVED in events
        assert AuthEventNames.OAUTH2_TOKEN_ISSUED in events
        assert events.count(AuthEventNames.OAUTH2_TOKEN_REVOKED) >= 2

    @pytest.mark.asyncio
    async def test_consent_deny_redirects_with_access_denied(self):
        app, svc, user_store = _build_test_app()
        await _seed_user(user_store)
        client = TestClient(app)

        reg = client.post(
            "/oauth2/register",
            json={"redirect_uris": ["https://app.example.com/cb"], "token_endpoint_auth_method": "none"},
        ).json()
        _, challenge = _make_pkce()
        _, consent_url = await svc.create_authorization_request(
            client_id=reg["client_id"],
            redirect_uri="https://app.example.com/cb",
            state="st9",
            code_challenge=challenge,
        )
        req_id = parse_qs(urlparse(consent_url).query)["request_id"][0]
        _login_user(client)
        r_deny = client.post(f"/oauth2/consent/{req_id}", json={"decision": "deny"})
        assert r_deny.status_code == 200
        qs = parse_qs(urlparse(r_deny.json()["redirectUrl"]).query)
        assert qs["error"] == ["access_denied"]
        assert qs["state"] == ["st9"]

    @pytest.mark.asyncio
    async def test_jwt_access_token_mode_with_idp_rs256(self):
        app, svc, user_store = _build_test_app(issue_jwt=True)
        await _seed_user(user_store)
        client = TestClient(app)

        r_as = client.get("/.well-known/oauth-authorization-server")
        assert r_as.json()["jwks_uri"] == "https://auth.example.com/.well-known/jwks.json"

        reg = client.post(
            "/oauth2/register",
            json={"redirect_uris": ["https://app.example.com/cb"], "token_endpoint_auth_method": "none"},
        ).json()
        verifier, challenge = _make_pkce()
        _, consent_url = await svc.create_authorization_request(
            client_id=reg["client_id"],
            redirect_uri="https://app.example.com/cb",
            code_challenge=challenge,
            scope="mcp:tools",
            resource="https://mcp.example.com/mcp",
        )
        req_id = parse_qs(urlparse(consent_url).query)["request_id"][0]
        _login_user(client)
        code = parse_qs(urlparse(client.post(f"/oauth2/consent/{req_id}", json={"decision": "approve"}).json()["redirectUrl"]).query)["code"][0]
        tok = client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": reg["client_id"],
                "redirect_uri": "https://app.example.com/cb",
                "code_verifier": verifier,
            },
        ).json()
        header = jwt.get_unverified_header(tok["access_token"])
        assert header["alg"] == "RS256"

        r_ok = TestClient(app).get(
            "/protected/tools",
            headers={"Authorization": f"Bearer {tok['access_token']}"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["sub"] == "user-1"


class TestSqliteStoreAndConsentUi:
    @pytest.mark.asyncio
    async def test_sqlite_store_persists_across_reopen(self, tmp_path: Path):
        db_file = tmp_path / "oauth2.db"
        store1 = SqliteOAuth2ServerStore(db_file)
        app1, svc1, user_store1 = _build_test_app(store=store1)
        user = await _seed_user(user_store1)

        saved_client, _ = await svc1.register_client(
            {"client_name": "Persist Client", "redirect_uris": ["https://app.example.com/cb"]}
        )
        verifier, challenge = _make_pkce()
        pending, _ = await svc1.create_authorization_request(
            client_id=saved_client.client_id,
            redirect_uri="https://app.example.com/cb",
            code_challenge=challenge,
            scope="mcp:tools",
        )
        from awesome_python_auth.models import AuthUser

        redirect_url = await svc1.approve_authorization(
            pending.request_id, AuthUser(sub=user.id, email=user.email)
        )
        code = parse_qs(urlparse(redirect_url).query)["code"][0]

        # Reopen database in a fresh store instance
        store2 = SqliteOAuth2ServerStore(db_file)
        svc2 = OAuth2ServerService(svc1.config, store=store2)
        assert (await store2.get_client(saved_client.client_id)) is not None

        pair = await svc2.exchange_authorization_code(
            code=code,
            client_id=saved_client.client_id,
            redirect_uri="https://app.example.com/cb",
            code_verifier=verifier,
        )
        assert await svc2.verify_access_token(pair["access_token"], required_scopes=["mcp:tools"]) is not None
        await svc2.revoke_token(pair["access_token"], client_id=saved_client.client_id)
        assert await svc2.verify_access_token(pair["access_token"]) is None

    def test_oauth_consent_ui_page_served(self):
        app, _, _ = _build_test_app()
        client = TestClient(app)
        resp = client.get("/auth/ui/oauth-consent")
        assert resp.status_code == 200
        assert 'data-i18n="oauth_consent_title"' in resp.text
        assert 'src="auth.js?v=2"' in resp.text


class TestMcpOAuthAdapter:
    @pytest.mark.asyncio
    async def test_mcp_adapter_with_stubbed_mcp_sdk(self, monkeypatch):
        # Provide lightweight stub modules so we don't require installing `mcp`
        class _Obj:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        mod_provider = types.ModuleType("mcp.server.auth.provider")
        mod_provider.AccessToken = _Obj
        mod_provider.AuthorizationCode = _Obj
        mod_provider.RefreshToken = _Obj
        mod_shared = types.ModuleType("mcp.shared.auth")
        mod_shared.OAuthClientInformationFull = _Obj
        mod_shared.OAuthToken = _Obj

        monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
        monkeypatch.setitem(sys.modules, "mcp.server", types.ModuleType("mcp.server"))
        monkeypatch.setitem(sys.modules, "mcp.server.auth", types.ModuleType("mcp.server.auth"))
        monkeypatch.setitem(sys.modules, "mcp.server.auth.provider", mod_provider)
        monkeypatch.setitem(sys.modules, "mcp.shared", types.ModuleType("mcp.shared"))
        monkeypatch.setitem(sys.modules, "mcp.shared.auth", mod_shared)

        svc = OAuth2ServerService(
            OAuth2ServerConfig(enabled=True, issuer="https://mcp.example.com"),
            InMemoryOAuth2ServerStore(),
        )
        adapter = AwesomeAuthMcpOAuthProvider(svc)

        fake_client = _Obj(
            client_id="mcp-cli-1",
            client_name="MCP Test",
            redirect_uris=["https://gemini.google.com/callback"],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
            client_secret=None,
            scope="mcp:tools",
        )
        await adapter.register_client(fake_client)
        loaded = await adapter.get_client("mcp-cli-1")
        assert loaded is not None and loaded.client_id == "mcp-cli-1"

        _, challenge = _make_pkce()
        consent_url = await adapter.authorize(
            fake_client,
            _Obj(
                redirect_uri="https://gemini.google.com/callback",
                scopes=["mcp:tools"],
                state="s1",
                code_challenge=challenge,
                resource="https://mcp.example.com/mcp",
            ),
        )
        req_id = parse_qs(urlparse(consent_url).query)["request_id"][0]
        from awesome_python_auth.models import AuthUser

        redir = await svc.approve_authorization(req_id, AuthUser(sub="u1", email="u1@example.com"))
        raw_code = parse_qs(urlparse(redir).query)["code"][0]

        loaded_code = await adapter.load_authorization_code(fake_client, raw_code)
        assert loaded_code is not None and loaded_code.code == raw_code

        tok = await adapter.exchange_authorization_code(fake_client, loaded_code)
        assert tok.token_type == "Bearer"

        loaded_access = await adapter.load_access_token(tok.access_token)
        assert loaded_access is not None and loaded_access.subject == "u1"

        loaded_refresh = await adapter.load_refresh_token(fake_client, tok.refresh_token)
        assert loaded_refresh is not None
        rotated = await adapter.exchange_refresh_token(fake_client, loaded_refresh, ["mcp:tools"])
        assert rotated.access_token != tok.access_token

        await adapter.revoke_token(_Obj(token=rotated.access_token, client_id="mcp-cli-1"))
        assert await adapter.load_access_token(rotated.access_token) is None

    @pytest.mark.asyncio
    async def test_mcp_oauth_adapter_confidential_client_refresh_revoke_and_replay(self, monkeypatch):
        """Regression test for Google Gemini / client_secret_post confidential MCP clients."""
        import sys
        import types
        from awesome_python_auth.mcp_oauth_adapter import AwesomeAuthMcpOAuthProvider
        from awesome_python_auth.models import AuthUser
        from awesome_python_auth.oauth2_server import OAuth2ProtocolError

        class _Obj:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        mod_provider = types.ModuleType("mcp.server.auth.provider")
        mod_provider.AccessToken = _Obj
        mod_provider.AuthorizationCode = _Obj
        mod_provider.RefreshToken = _Obj
        mod_shared = types.ModuleType("mcp.shared.auth")
        mod_shared.OAuthClientInformationFull = _Obj
        mod_shared.OAuthToken = _Obj
        monkeypatch.setitem(sys.modules, "mcp", types.ModuleType("mcp"))
        monkeypatch.setitem(sys.modules, "mcp.server", types.ModuleType("mcp.server"))
        monkeypatch.setitem(sys.modules, "mcp.server.auth", types.ModuleType("mcp.server.auth"))
        monkeypatch.setitem(sys.modules, "mcp.server.auth.provider", mod_provider)
        monkeypatch.setitem(sys.modules, "mcp.shared", types.ModuleType("mcp.shared"))
        monkeypatch.setitem(sys.modules, "mcp.shared.auth", mod_shared)

        bus = AuthEventBus()
        revoked_events = []
        bus.on_event(AuthEventNames.OAUTH2_TOKEN_REVOKED, lambda p: revoked_events.append(p))

        svc = OAuth2ServerService(
            OAuth2ServerConfig(enabled=True, issuer="https://mcp.example.com"),
            InMemoryOAuth2ServerStore(),
            event_bus=bus,
        )
        adapter = AwesomeAuthMcpOAuthProvider(svc)

        conf_client = _Obj(
            client_id="gemini-conf-1",
            client_name="Google",
            redirect_uris=["https://oauth-redirect.googleusercontent.com/r/app"],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="client_secret_post",
            client_secret="super-secret-value",
            scope="mcp:tools",
        )
        await adapter.register_client(conf_client)

        _, challenge = _make_pkce()
        consent_url = await adapter.authorize(
            conf_client,
            _Obj(
                redirect_uri="https://oauth-redirect.googleusercontent.com/r/app",
                scopes=["mcp:tools"],
                state="st1",
                code_challenge=challenge,
                resource="https://mcp.example.com/mcp",
            ),
        )
        req_id = parse_qs(urlparse(consent_url).query)["request_id"][0]
        redir = await svc.approve_authorization(req_id, AuthUser(sub="admin", email="admin@local"))
        raw_code = parse_qs(urlparse(redir).query)["code"][0]
        code_obj = await adapter.load_authorization_code(conf_client, raw_code)
        tok1 = await adapter.exchange_authorization_code(conf_client, code_obj)

        # Case A: adapter.get_client() omits client_secret (default store hashes it)
        stripped_client = await adapter.get_client("gemini-conf-1")
        assert stripped_client.token_endpoint_auth_method == "client_secret_post"
        loaded_ref1 = await adapter.load_refresh_token(stripped_client, tok1.refresh_token)
        assert loaded_ref1 is not None
        assert loaded_ref1.resource == "https://mcp.example.com/mcp"
        tok2 = await adapter.exchange_refresh_token(stripped_client, loaded_ref1, ["mcp:tools"])
        assert tok2.access_token != tok1.access_token

        # Case B: consumer supplies decrypted client_secret -> validated directly
        loaded_ref2 = await adapter.load_refresh_token(conf_client, tok2.refresh_token)
        tok3 = await adapter.exchange_refresh_token(conf_client, loaded_ref2, ["mcp:tools"])
        assert tok3.access_token != tok2.access_token

        # Case C: wrong client_secret supplied explicitly -> still rejected!
        wrong_client = _Obj(
            client_id="gemini-conf-1",
            token_endpoint_auth_method="client_secret_post",
            client_secret="WRONG",
        )
        loaded_ref3 = await adapter.load_refresh_token(wrong_client, tok3.refresh_token)
        with pytest.raises(OAuth2ProtocolError):
            await adapter.exchange_refresh_token(wrong_client, loaded_ref3, ["mcp:tools"])

        # Case D: revoke_token works for confidential clients without raw secret on Token
        await adapter.revoke_token(_Obj(token=tok3.access_token, client_id="gemini-conf-1"))
        assert await adapter.load_access_token(tok3.access_token) is None

        # Case E: replaying old rotated refresh token via load_refresh_token revokes the family
        assert await adapter.load_refresh_token(stripped_client, tok1.refresh_token) is None
        assert await adapter.load_refresh_token(stripped_client, tok3.refresh_token) is None
        assert any(e.get("reason") == "refresh_token_reuse" for e in revoked_events)
