"""Optional FastMCP / MCP SDK bridge for :class:`~awesome_python_auth.oauth2_server.OAuth2ServerService`.

The ``mcp`` package is imported lazily so ``awesome-python-auth`` carries no
hard dependency on it.

Usage::

    from mcp.server.fastmcp import FastMCP
    from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
    from awesome_python_auth import (
        OAuth2ServerConfig,
        OAuth2ServerService,
        SqliteOAuth2ServerStore,
        AwesomeAuthMcpOAuthProvider,
    )

    oauth_service = OAuth2ServerService(
        OAuth2ServerConfig(enabled=True, issuer="https://mcp.example.com"),
        SqliteOAuth2ServerStore("oauth2.db"),
    )
    provider = AwesomeAuthMcpOAuthProvider(oauth_service)
    mcp = FastMCP(
        name="My MCP Server",
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url="https://mcp.example.com",
            resource_server_url="https://mcp.example.com/mcp",
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=["mcp:tools"]),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
"""

from __future__ import annotations

from typing import Any

from pydantic import AnyUrl

from .events import AuthEventNames
from .oauth2_server import OAuth2Client, OAuth2ServerService, _sha256_hex


def _require_mcp_sdk() -> tuple[Any, Any, Any, Any, Any]:
    try:
        from mcp.server.auth.provider import (
            AccessToken,
            AuthorizationCode,
            RefreshToken,
        )
        from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
    except ImportError as exc:
        raise ImportError(
            "The optional 'mcp' package is required to use AwesomeAuthMcpOAuthProvider. "
            "Install it with: pip install mcp"
        ) from exc
    return AccessToken, AuthorizationCode, RefreshToken, OAuthClientInformationFull, OAuthToken


class AwesomeAuthMcpOAuthProvider:
    """Adapts :class:`OAuth2ServerService` to ``mcp.server.auth.provider.OAuthAuthorizationServerProvider``."""

    def __init__(self, service: OAuth2ServerService) -> None:
        self.service = service

    async def get_client(self, client_id: str) -> Any | None:
        _, _, _, OAuthClientInformationFull, _ = _require_mcp_sdk()
        client = await self.service.store.get_client(client_id)
        if client is None:
            return None
        return OAuthClientInformationFull(
            client_id=client.client_id,
            client_name=client.client_name or None,
            redirect_uris=[AnyUrl(u) for u in client.redirect_uris],
            grant_types=list(client.grant_types),
            response_types=list(client.response_types),
            token_endpoint_auth_method=client.token_endpoint_auth_method,
            scope=" ".join(client.scopes) if client.scopes else None,
        )

    async def register_client(self, client_info: Any) -> None:
        secret_hash = (
            _sha256_hex(client_info.client_secret)
            if getattr(client_info, "client_secret", None)
            else None
        )
        client = OAuth2Client(
            client_id=client_info.client_id,
            client_name=getattr(client_info, "client_name", None) or "",
            redirect_uris=[str(u) for u in (client_info.redirect_uris or [])],
            grant_types=list(getattr(client_info, "grant_types", None) or ["authorization_code", "refresh_token"]),
            response_types=list(getattr(client_info, "response_types", None) or ["code"]),
            token_endpoint_auth_method=getattr(client_info, "token_endpoint_auth_method", None) or "none",
            client_secret_hash=secret_hash,
            scopes=(getattr(client_info, "scope", None) or "").split() or list(self.service.config.default_scopes),
        )
        await self.service.store.save_client(client)

    async def authorize(self, client: Any, params: Any) -> str:
        _, consent_url = await self.service.create_authorization_request(
            client_id=client.client_id,
            redirect_uri=str(params.redirect_uri),
            response_type="code",
            scope=" ".join(params.scopes) if getattr(params, "scopes", None) else None,
            state=getattr(params, "state", None),
            code_challenge=getattr(params, "code_challenge", None),
            code_challenge_method="S256",
            resource=getattr(params, "resource", None),
        )
        return consent_url

    async def load_authorization_code(self, client: Any, authorization_code: str) -> Any | None:
        _, AuthorizationCode, _, _, _ = _require_mcp_sdk()
        rec = await self.service.store.consume_auth_code(_sha256_hex(authorization_code))
        if rec is None or rec.client_id != client.client_id:
            return None
        # Put back so exchange_authorization_code can atomically consume it
        await self.service.store.save_auth_code(rec)
        return AuthorizationCode(
            code=authorization_code,
            scopes=list(rec.scopes),
            expires_at=float(rec.expires_at),
            client_id=rec.client_id,
            code_challenge=rec.code_challenge or "",
            redirect_uri=AnyUrl(rec.redirect_uri),
            redirect_uri_provided_explicitly=True,
            resource=rec.resource,
            subject=rec.user_id,
        )

    async def exchange_authorization_code(self, client: Any, authorization_code: Any) -> Any:
        _, _, _, _, OAuthToken = _require_mcp_sdk()
        auth_code = await self.service.store.consume_auth_code(_sha256_hex(authorization_code.code))
        if auth_code is None or auth_code.client_id != client.client_id:
            raise ValueError("Authorization code is invalid, expired, or already used.")
        pair = await self.service._issue_token_pair(
            client_id=client.client_id,
            user_id=auth_code.user_id,
            user_email=auth_code.user_email,
            scopes=auth_code.scopes,
            resource=auth_code.resource,
        )
        return OAuthToken(**pair)

    async def load_refresh_token(self, client: Any, refresh_token: str) -> Any | None:
        _, _, RefreshToken, _, _ = _require_mcp_sdk()
        rec = await self.service.store.get_token(_sha256_hex(refresh_token), include_revoked=True)
        if rec is None or rec.token_type != "refresh" or rec.client_id != client.client_id:
            return None
        if rec.revoked:
            # OAuth 2.1 replay protection: revoke the entire token family immediately
            # because the MCP SDK rejects refresh when load_refresh_token returns None.
            await self.service.store.revoke_token_family(rec.family_id)
            self.service._emit(
                AuthEventNames.OAUTH2_TOKEN_REVOKED,
                {
                    "clientId": rec.client_id,
                    "userId": rec.user_id,
                    "familyId": rec.family_id,
                    "reason": "refresh_token_reuse",
                },
            )
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=rec.client_id,
            scopes=list(rec.scopes),
            expires_at=int(rec.expires_at),
            resource=rec.resource,
            subject=rec.user_id,
        )

    async def exchange_refresh_token(
        self,
        client: Any,
        refresh_token: Any,
        scopes: list[str],
    ) -> Any:
        _, _, _, _, OAuthToken = _require_mcp_sdk()
        # The MCP SDK's ClientAuthenticator already authenticated confidential clients
        # before calling exchange_refresh_token(). Pass client_secret if the consumer
        # populated it on `client`, otherwise avoid re-checking against a missing secret.
        client_secret = getattr(client, "client_secret", None)
        pair = await self.service.exchange_refresh_token(
            refresh_token=refresh_token.token,
            client_id=client.client_id,
            client_secret=client_secret,
            scope=" ".join(scopes) if scopes else None,
            skip_client_auth=(client_secret is None),
        )
        return OAuthToken(**pair)

    async def load_access_token(self, token: str) -> Any | None:
        AccessToken, _, _, _, _ = _require_mcp_sdk()
        rec = await self.service.verify_access_token(token)
        if rec is None:
            return None
        return AccessToken(
            token=token,
            client_id=rec.client_id,
            scopes=list(rec.scopes),
            expires_at=int(rec.expires_at),
            resource=rec.resource,
            subject=rec.user_id,
        )

    async def revoke_token(self, token: Any) -> None:
        raw = getattr(token, "token", None)
        if raw:
            await self.service.revoke_token(
                raw,
                client_id=getattr(token, "client_id", None),
                skip_client_auth=True,
            )


__all__ = ["AwesomeAuthMcpOAuthProvider"]
