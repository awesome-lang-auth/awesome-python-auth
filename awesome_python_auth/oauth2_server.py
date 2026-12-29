"""OAuth 2.1 Authorization Server for awesome-python-auth.

Implements a portable, RFC-compliant OAuth 2.1 Authorization Server suitable for
AI/MCP connectors (Gemini, Claude, ChatGPT), SPAs, mobile apps, and third-party
OAuth clients — with zero extra runtime dependencies beyond what
``awesome-python-auth`` already requires.

Supported RFCs & flows
----------------------
- **RFC 8414** — Authorization Server Metadata
  (``GET /.well-known/oauth-authorization-server``)
- **RFC 9728** — OAuth 2.0 Protected Resource Metadata
  (``GET /.well-known/oauth-protected-resource`` and ``/.../{resource_path}``)
- **RFC 7591** — Dynamic Client Registration (``POST {oauth_prefix}/register``)
- **OAuth 2.1 / RFC 7636** — Authorization Code + PKCE ``S256`` (``GET /authorize``,
  consent API ``GET|POST /consent/{request_id}``, ``POST /token``)
- **Refresh Token Rotation with Reuse Detection** (replay of a rotated refresh
  token revokes the entire token family)
- **RFC 7009** — Token Revocation (``POST {oauth_prefix}/revoke``)
- **RFC 7662** — Token Introspection (``POST {oauth_prefix}/introspect``)
- **Opaque SHA-256 hashed tokens** (default) or **RS256 JWT access tokens** when
  paired with :class:`~awesome_python_auth.idp.IdProviderConfig`

Cross-language design note
--------------------------
All store methods, event names, and camelCase consent API payloads mirror the
rest of the ``awesome-lang-auth`` ecosystem so this module can be ported 1:1 to
``awesome-node-auth``, Angular, and Flutter backends/frontends.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

import jwt
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from .dependencies import require_auth
from .events import AuthEventBus, AuthEventNames
from .idp import IdProviderConfig, resolve_idp_keypair
from .models import AuthUser


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.time()


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _generate_opaque(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _build_redirect_url(base_url: str, **params: str | None) -> str:
    parsed = urlparse(base_url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    for k, v in params.items():
        if v is not None:
            query[k] = v
    return urlunparse(parsed._replace(query=urlencode(query)))


def _oauth_error(
    error: str,
    description: str,
    status_code: int = status.HTTP_400_BAD_REQUEST,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers=headers,
    )


def _is_valid_redirect_uri(uri: str) -> bool:
    """Allow https:// URIs, http://localhost / 127.0.0.1 / [::1], or custom app schemes."""
    try:
        parsed = urlparse(uri)
    except Exception:
        return False
    if not parsed.scheme or parsed.fragment:
        return False
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return bool(parsed.netloc)
    if scheme == "http":
        host = (parsed.hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1")
    # Allow native app / reverse-DNS custom URI schemes (e.g. myapp://callback)
    if scheme in ("javascript", "data", "file", "blob", "vbscript"):
        return False
    return bool(parsed.netloc or parsed.path)


def _normalize_issuer(url: str) -> str:
    return (url or "").strip().rstrip("/")


def _normalize_prefix(prefix: str) -> str:
    p = (prefix or "/oauth2").strip()
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/oauth2"


def _parse_scopes(scope_str: str | list[str] | None) -> list[str]:
    if not scope_str:
        return []
    raw_items = scope_str if isinstance(scope_str, list) else scope_str.split()
    out: list[str] = []
    for item in raw_items:
        for part in str(item).split():
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


class OAuth2ProtocolError(Exception):
    """Structured OAuth 2.1 error convertible to an RFC 6749 JSON response."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code

    def to_response(self) -> JSONResponse:
        extra = None
        if self.status_code == status.HTTP_401_UNAUTHORIZED:
            extra = {"WWW-Authenticate": "Basic"}
        return _oauth_error(self.error, self.description, self.status_code, extra)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class OAuth2ServerConfig:
    """Configuration for the OAuth 2.1 Authorization Server."""

    enabled: bool = False
    issuer: str = ""
    oauth_prefix: str = "/oauth2"
    resource_urls: list[str] = field(default_factory=list)
    supported_scopes: list[str] = field(
        default_factory=lambda: ["openid", "profile", "email", "mcp:tools"]
    )
    default_scopes: list[str] = field(default_factory=lambda: ["mcp:tools"])
    allow_dynamic_client_registration: bool = True
    require_pkce: bool = True
    allow_plain_pkce: bool = False
    auth_request_ttl: int = 600
    auth_code_ttl: int = 300
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 60 * 60 * 24 * 30
    rotate_refresh_tokens: bool = True
    issue_jwt_access_tokens: bool = False
    consent_url: str | None = None
    auto_approve_clients: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.issuer = _normalize_issuer(self.issuer)
        self.oauth_prefix = _normalize_prefix(self.oauth_prefix)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class OAuth2Client(BaseModel):
    """Registered OAuth 2.1 client record (RFC 7591)."""

    client_id: str
    client_name: str = ""
    redirect_uris: list[str] = Field(default_factory=list)
    grant_types: list[str] = Field(
        default_factory=lambda: ["authorization_code", "refresh_token"]
    )
    response_types: list[str] = Field(default_factory=lambda: ["code"])
    token_endpoint_auth_method: str = "none"
    client_secret_hash: str | None = None
    scopes: list[str] = Field(default_factory=list)
    created_at: float = Field(default_factory=_now)

    def to_api_dict(self) -> dict[str, Any]:
        """Return safe camelCase representation for admin/consent UIs."""
        return {
            "clientId": self.client_id,
            "clientName": self.client_name,
            "redirectUris": list(self.redirect_uris),
            "grantTypes": list(self.grant_types),
            "responseTypes": list(self.response_types),
            "tokenEndpointAuthMethod": self.token_endpoint_auth_method,
            "scopes": list(self.scopes),
            "createdAt": self.created_at,
        }


class OAuth2PendingAuth(BaseModel):
    """In-flight authorization request awaiting user consent."""

    request_id: str
    client_id: str
    redirect_uri: str
    scopes: list[str] = Field(default_factory=list)
    state: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str = "S256"
    resource: str | None = None
    expires_at: float
    created_at: float = Field(default_factory=_now)


class OAuth2AuthCode(BaseModel):
    """One-time authorization code stored hashed by SHA-256."""

    code_hash: str
    client_id: str
    user_id: str
    user_email: str
    redirect_uri: str
    scopes: list[str] = Field(default_factory=list)
    code_challenge: str | None = None
    code_challenge_method: str = "S256"
    resource: str | None = None
    expires_at: float
    created_at: float = Field(default_factory=_now)


class OAuth2TokenRecord(BaseModel):
    """Persisted opaque access or refresh token record (hashed by SHA-256)."""

    token_hash: str
    token_type: str  # "access" | "refresh"
    family_id: str
    client_id: str
    user_id: str
    user_email: str
    scopes: list[str] = Field(default_factory=list)
    resource: str | None = None
    expires_at: float
    revoked: bool = False
    created_at: float = Field(default_factory=_now)


# ---------------------------------------------------------------------------
# Store Interface + InMemory + Stdlib SQLite Implementations
# ---------------------------------------------------------------------------


class OAuth2ServerStore(ABC):
    """Abstract async persistence store for OAuth 2.1 server state."""

    @abstractmethod
    async def save_client(self, client: OAuth2Client) -> OAuth2Client: ...

    @abstractmethod
    async def get_client(self, client_id: str) -> OAuth2Client | None: ...

    @abstractmethod
    async def list_clients(self) -> list[OAuth2Client]: ...

    @abstractmethod
    async def delete_client(self, client_id: str) -> bool: ...

    @abstractmethod
    async def save_pending_auth(self, pending: OAuth2PendingAuth) -> None: ...

    @abstractmethod
    async def get_pending_auth(self, request_id: str) -> OAuth2PendingAuth | None: ...

    @abstractmethod
    async def delete_pending_auth(self, request_id: str) -> None: ...

    @abstractmethod
    async def save_auth_code(self, code: OAuth2AuthCode) -> None: ...

    @abstractmethod
    async def consume_auth_code(self, code_hash: str) -> OAuth2AuthCode | None: ...

    @abstractmethod
    async def save_token(self, token: OAuth2TokenRecord) -> None: ...

    @abstractmethod
    async def get_token(
        self, token_hash: str, *, include_revoked: bool = False
    ) -> OAuth2TokenRecord | None: ...

    @abstractmethod
    async def revoke_token(self, token_hash: str) -> bool: ...

    @abstractmethod
    async def revoke_token_family(self, family_id: str) -> int: ...

    @abstractmethod
    async def revoke_client_tokens(self, client_id: str) -> int: ...

    @abstractmethod
    async def list_tokens_for_user(
        self, user_id: str, *, active_only: bool = True
    ) -> list[OAuth2TokenRecord]: ...


class InMemoryOAuth2ServerStore(OAuth2ServerStore):
    """In-memory OAuth 2.1 store for tests and single-process prototypes."""

    def __init__(self) -> None:
        self._clients: dict[str, OAuth2Client] = {}
        self._pending: dict[str, OAuth2PendingAuth] = {}
        self._codes: dict[str, OAuth2AuthCode] = {}
        self._tokens: dict[str, OAuth2TokenRecord] = {}

    def _prune(self) -> None:
        now = _now()
        for k in [k for k, v in self._pending.items() if v.expires_at <= now]:
            del self._pending[k]
        for k in [k for k, v in self._codes.items() if v.expires_at <= now]:
            del self._codes[k]

    async def save_client(self, client: OAuth2Client) -> OAuth2Client:
        self._clients[client.client_id] = client.model_copy(deep=True)
        return client.model_copy(deep=True)

    async def get_client(self, client_id: str) -> OAuth2Client | None:
        c = self._clients.get(client_id)
        return c.model_copy(deep=True) if c else None

    async def list_clients(self) -> list[OAuth2Client]:
        return [
            c.model_copy(deep=True)
            for c in sorted(self._clients.values(), key=lambda x: x.created_at, reverse=True)
        ]

    async def delete_client(self, client_id: str) -> bool:
        return self._clients.pop(client_id, None) is not None

    async def save_pending_auth(self, pending: OAuth2PendingAuth) -> None:
        self._prune()
        self._pending[pending.request_id] = pending.model_copy(deep=True)

    async def get_pending_auth(self, request_id: str) -> OAuth2PendingAuth | None:
        self._prune()
        p = self._pending.get(request_id)
        return p.model_copy(deep=True) if p else None

    async def delete_pending_auth(self, request_id: str) -> None:
        self._pending.pop(request_id, None)

    async def save_auth_code(self, code: OAuth2AuthCode) -> None:
        self._prune()
        self._codes[code.code_hash] = code.model_copy(deep=True)

    async def consume_auth_code(self, code_hash: str) -> OAuth2AuthCode | None:
        self._prune()
        code = self._codes.pop(code_hash, None)
        if code is None or code.expires_at <= _now():
            return None
        return code.model_copy(deep=True)

    async def save_token(self, token: OAuth2TokenRecord) -> None:
        self._tokens[token.token_hash] = token.model_copy(deep=True)

    async def get_token(
        self, token_hash: str, *, include_revoked: bool = False
    ) -> OAuth2TokenRecord | None:
        rec = self._tokens.get(token_hash)
        if rec is None:
            return None
        if rec.expires_at <= _now():
            return None
        if rec.revoked and not include_revoked:
            return None
        return rec.model_copy(deep=True)

    async def revoke_token(self, token_hash: str) -> bool:
        rec = self._tokens.get(token_hash)
        if rec is None or rec.revoked:
            return False
        rec.revoked = True
        return True

    async def revoke_token_family(self, family_id: str) -> int:
        count = 0
        for rec in self._tokens.values():
            if rec.family_id == family_id and not rec.revoked:
                rec.revoked = True
                count += 1
        return count

    async def revoke_client_tokens(self, client_id: str) -> int:
        count = 0
        for rec in self._tokens.values():
            if rec.client_id == client_id and not rec.revoked:
                rec.revoked = True
                count += 1
        return count

    async def list_tokens_for_user(
        self, user_id: str, *, active_only: bool = True
    ) -> list[OAuth2TokenRecord]:
        now = _now()
        out = []
        for rec in self._tokens.values():
            if rec.user_id != user_id:
                continue
            if active_only and (rec.revoked or rec.expires_at <= now):
                continue
            out.append(rec.model_copy(deep=True))
        out.sort(key=lambda x: x.created_at, reverse=True)
        return out


class SqliteOAuth2ServerStore(OAuth2ServerStore):
    """Production-ready persistent SQLite store using only Python stdlib ``sqlite3``.

    Uses WAL mode and serializes writes behind an :class:`asyncio.Lock` while
    offloading blocking SQLite calls via :func:`asyncio.to_thread`.
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS oauth2_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL DEFAULT '',
        redirect_uris_json TEXT NOT NULL,
        grant_types_json TEXT NOT NULL,
        response_types_json TEXT NOT NULL,
        token_endpoint_auth_method TEXT NOT NULL,
        client_secret_hash TEXT,
        scopes_json TEXT NOT NULL,
        created_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth2_pending_auth (
        request_id TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        state TEXT,
        code_challenge TEXT,
        code_challenge_method TEXT NOT NULL,
        resource TEXT,
        expires_at REAL NOT NULL,
        created_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth2_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        user_email TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        code_challenge TEXT,
        code_challenge_method TEXT NOT NULL,
        resource TEXT,
        expires_at REAL NOT NULL,
        created_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oauth2_tokens (
        token_hash TEXT PRIMARY KEY,
        token_type TEXT NOT NULL,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        user_email TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        resource TEXT,
        expires_at REAL NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_family ON oauth2_tokens(family_id);
    CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_client ON oauth2_tokens(client_id);
    CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_user ON oauth2_tokens(user_id);
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = asyncio.Lock()
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(self._SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    async def _run(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        async with self._lock:
            def _exec() -> Any:
                with self._connect() as conn:
                    res = fn(conn)
                    conn.commit()
                    return res
            return await asyncio.to_thread(_exec)

    @staticmethod
    def _row_to_client(row: sqlite3.Row) -> OAuth2Client:
        return OAuth2Client(
            client_id=row["client_id"],
            client_name=row["client_name"],
            redirect_uris=json.loads(row["redirect_uris_json"]),
            grant_types=json.loads(row["grant_types_json"]),
            response_types=json.loads(row["response_types_json"]),
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            client_secret_hash=row["client_secret_hash"],
            scopes=json.loads(row["scopes_json"]),
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_token(row: sqlite3.Row) -> OAuth2TokenRecord:
        return OAuth2TokenRecord(
            token_hash=row["token_hash"],
            token_type=row["token_type"],
            family_id=row["family_id"],
            client_id=row["client_id"],
            user_id=row["user_id"],
            user_email=row["user_email"],
            scopes=json.loads(row["scopes_json"]),
            resource=row["resource"],
            expires_at=row["expires_at"],
            revoked=bool(row["revoked"]),
            created_at=row["created_at"],
        )

    async def save_client(self, client: OAuth2Client) -> OAuth2Client:
        def _op(conn: sqlite3.Connection) -> OAuth2Client:
            conn.execute(
                """
                INSERT INTO oauth2_clients (
                    client_id, client_name, redirect_uris_json, grant_types_json,
                    response_types_json, token_endpoint_auth_method,
                    client_secret_hash, scopes_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_id) DO UPDATE SET
                    client_name=excluded.client_name,
                    redirect_uris_json=excluded.redirect_uris_json,
                    grant_types_json=excluded.grant_types_json,
                    response_types_json=excluded.response_types_json,
                    token_endpoint_auth_method=excluded.token_endpoint_auth_method,
                    client_secret_hash=excluded.client_secret_hash,
                    scopes_json=excluded.scopes_json
                """,
                (
                    client.client_id,
                    client.client_name,
                    json.dumps(client.redirect_uris),
                    json.dumps(client.grant_types),
                    json.dumps(client.response_types),
                    client.token_endpoint_auth_method,
                    client.client_secret_hash,
                    json.dumps(client.scopes),
                    client.created_at,
                ),
            )
            return client.model_copy(deep=True)
        return await self._run(_op)

    async def get_client(self, client_id: str) -> OAuth2Client | None:
        def _op(conn: sqlite3.Connection) -> OAuth2Client | None:
            row = conn.execute(
                "SELECT * FROM oauth2_clients WHERE client_id = ?", (client_id,)
            ).fetchone()
            return self._row_to_client(row) if row else None
        return await self._run(_op)

    async def list_clients(self) -> list[OAuth2Client]:
        def _op(conn: sqlite3.Connection) -> list[OAuth2Client]:
            rows = conn.execute(
                "SELECT * FROM oauth2_clients ORDER BY created_at DESC"
            ).fetchall()
            return [self._row_to_client(r) for r in rows]
        return await self._run(_op)

    async def delete_client(self, client_id: str) -> bool:
        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "DELETE FROM oauth2_clients WHERE client_id = ?", (client_id,)
            )
            return cur.rowcount > 0
        return await self._run(_op)

    async def save_pending_auth(self, pending: OAuth2PendingAuth) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "DELETE FROM oauth2_pending_auth WHERE expires_at <= ?", (_now(),)
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth2_pending_auth (
                    request_id, client_id, redirect_uri, scopes_json, state,
                    code_challenge, code_challenge_method, resource,
                    expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pending.request_id,
                    pending.client_id,
                    pending.redirect_uri,
                    json.dumps(pending.scopes),
                    pending.state,
                    pending.code_challenge,
                    pending.code_challenge_method,
                    pending.resource,
                    pending.expires_at,
                    pending.created_at,
                ),
            )
        await self._run(_op)

    async def get_pending_auth(self, request_id: str) -> OAuth2PendingAuth | None:
        def _op(conn: sqlite3.Connection) -> OAuth2PendingAuth | None:
            row = conn.execute(
                "SELECT * FROM oauth2_pending_auth WHERE request_id = ? AND expires_at > ?",
                (request_id, _now()),
            ).fetchone()
            if not row:
                return None
            return OAuth2PendingAuth(
                request_id=row["request_id"],
                client_id=row["client_id"],
                redirect_uri=row["redirect_uri"],
                scopes=json.loads(row["scopes_json"]),
                state=row["state"],
                code_challenge=row["code_challenge"],
                code_challenge_method=row["code_challenge_method"],
                resource=row["resource"],
                expires_at=row["expires_at"],
                created_at=row["created_at"],
            )
        return await self._run(_op)

    async def delete_pending_auth(self, request_id: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "DELETE FROM oauth2_pending_auth WHERE request_id = ?", (request_id,)
            )
        await self._run(_op)

    async def save_auth_code(self, code: OAuth2AuthCode) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute("DELETE FROM oauth2_codes WHERE expires_at <= ?", (_now(),))
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth2_codes (
                    code_hash, client_id, user_id, user_email, redirect_uri,
                    scopes_json, code_challenge, code_challenge_method,
                    resource, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    code.code_hash,
                    code.client_id,
                    code.user_id,
                    code.user_email,
                    code.redirect_uri,
                    json.dumps(code.scopes),
                    code.code_challenge,
                    code.code_challenge_method,
                    code.resource,
                    code.expires_at,
                    code.created_at,
                ),
            )
        await self._run(_op)

    async def consume_auth_code(self, code_hash: str) -> OAuth2AuthCode | None:
        def _op(conn: sqlite3.Connection) -> OAuth2AuthCode | None:
            now = _now()
            row = conn.execute(
                "SELECT * FROM oauth2_codes WHERE code_hash = ? AND expires_at > ?",
                (code_hash, now),
            ).fetchone()
            if not row:
                return None
            cur = conn.execute(
                "DELETE FROM oauth2_codes WHERE code_hash = ?", (code_hash,)
            )
            if cur.rowcount == 0:
                return None
            return OAuth2AuthCode(
                code_hash=row["code_hash"],
                client_id=row["client_id"],
                user_id=row["user_id"],
                user_email=row["user_email"],
                redirect_uri=row["redirect_uri"],
                scopes=json.loads(row["scopes_json"]),
                code_challenge=row["code_challenge"],
                code_challenge_method=row["code_challenge_method"],
                resource=row["resource"],
                expires_at=row["expires_at"],
                created_at=row["created_at"],
            )
        return await self._run(_op)

    async def save_token(self, token: OAuth2TokenRecord) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth2_tokens (
                    token_hash, token_type, family_id, client_id, user_id,
                    user_email, scopes_json, resource, expires_at, revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token.token_hash,
                    token.token_type,
                    token.family_id,
                    token.client_id,
                    token.user_id,
                    token.user_email,
                    json.dumps(token.scopes),
                    token.resource,
                    token.expires_at,
                    1 if token.revoked else 0,
                    token.created_at,
                ),
            )
        await self._run(_op)

    async def get_token(
        self, token_hash: str, *, include_revoked: bool = False
    ) -> OAuth2TokenRecord | None:
        def _op(conn: sqlite3.Connection) -> OAuth2TokenRecord | None:
            sql = "SELECT * FROM oauth2_tokens WHERE token_hash = ? AND expires_at > ?"
            if not include_revoked:
                sql += " AND revoked = 0"
            row = conn.execute(sql, (token_hash, _now())).fetchone()
            return self._row_to_token(row) if row else None
        return await self._run(_op)

    async def revoke_token(self, token_hash: str) -> bool:
        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE oauth2_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                (token_hash,),
            )
            return cur.rowcount > 0
        return await self._run(_op)

    async def revoke_token_family(self, family_id: str) -> int:
        def _op(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                "UPDATE oauth2_tokens SET revoked = 1 WHERE family_id = ? AND revoked = 0",
                (family_id,),
            )
            return cur.rowcount
        return await self._run(_op)

    async def revoke_client_tokens(self, client_id: str) -> int:
        def _op(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                "UPDATE oauth2_tokens SET revoked = 1 WHERE client_id = ? AND revoked = 0",
                (client_id,),
            )
            return cur.rowcount
        return await self._run(_op)

    async def list_tokens_for_user(
        self, user_id: str, *, active_only: bool = True
    ) -> list[OAuth2TokenRecord]:
        def _op(conn: sqlite3.Connection) -> list[OAuth2TokenRecord]:
            if active_only:
                rows = conn.execute(
                    "SELECT * FROM oauth2_tokens WHERE user_id = ? AND revoked = 0 AND expires_at > ? ORDER BY created_at DESC",
                    (user_id, _now()),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM oauth2_tokens WHERE user_id = ? ORDER BY created_at DESC LIMIT 200",
                    (user_id,),
                ).fetchall()
            return [self._row_to_token(r) for r in rows]
        return await self._run(_op)


# ---------------------------------------------------------------------------
# Core Service
# ---------------------------------------------------------------------------


class OAuth2ServerService:
    """Protocol-level OAuth 2.1 Authorization Server service."""

    def __init__(
        self,
        config: OAuth2ServerConfig,
        store: OAuth2ServerStore | None = None,
        *,
        api_prefix: str = "/auth",
        event_bus: AuthEventBus | None = None,
        id_provider: IdProviderConfig | None = None,
    ) -> None:
        self.config = config
        self.store = store or InMemoryOAuth2ServerStore()
        self.api_prefix = api_prefix.rstrip("/") or "/auth"
        self.event_bus = event_bus
        self.id_provider = id_provider
        self._idp_keypair: tuple[str, str] | None = None
        if config.issue_jwt_access_tokens and id_provider is not None:
            self._idp_keypair = resolve_idp_keypair(id_provider)

    def _emit(self, event_name: str, data: dict[str, Any]) -> None:
        if self.event_bus is not None:
            try:
                self.event_bus.publish(event_name, data)
            except Exception:
                pass

    def _effective_issuer(self, base_url: str = "") -> str:
        if self.config.issuer:
            return self.config.issuer
        return _normalize_issuer(base_url)

    def _effective_consent_url(self, base_url: str = "") -> str:
        if self.config.consent_url:
            return self.config.consent_url
        issuer = self._effective_issuer(base_url)
        return f"{issuer}{self.api_prefix}/ui/oauth-consent"

    def _filter_scopes(self, requested: list[str]) -> list[str]:
        if not requested:
            return list(self.config.default_scopes)
        allowed = set(self.config.supported_scopes)
        if not allowed:
            return requested
        invalid = [s for s in requested if s not in allowed]
        if invalid:
            raise OAuth2ProtocolError(
                "invalid_scope",
                f"Unsupported scope(s): {', '.join(invalid)}",
            )
        return requested

    @staticmethod
    def verify_pkce(
        code_verifier: str,
        code_challenge: str,
        method: str = "S256",
    ) -> bool:
        if not code_verifier or not code_challenge:
            return False
        if len(code_verifier) < 43 or len(code_verifier) > 128:
            return False
        m = (method or "S256").upper()
        if m == "S256":
            computed = _pkce_s256(code_verifier)
            return hmac.compare_digest(computed, code_challenge)
        if m == "PLAIN":
            return hmac.compare_digest(code_verifier, code_challenge)
        return False

    def _verify_client_auth(
        self,
        client: OAuth2Client,
        client_secret: str | None,
    ) -> None:
        if client.token_endpoint_auth_method == "none" or not client.client_secret_hash:
            return
        if not client_secret:
            raise OAuth2ProtocolError(
                "invalid_client",
                "client_secret is required for this client.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        if not hmac.compare_digest(_sha256_hex(client_secret), client.client_secret_hash):
            raise OAuth2ProtocolError(
                "invalid_client",
                "Invalid client credentials.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

    # ── Discovery Metadata (RFC 8414 & RFC 9728) ────────────────────────────

    def build_authorization_server_metadata(self, base_url: str = "") -> dict[str, Any]:
        issuer = self._effective_issuer(base_url)
        prefix = f"{issuer}{self.config.oauth_prefix}"
        methods = ["S256"]
        if self.config.allow_plain_pkce:
            methods.append("plain")
        meta: dict[str, Any] = {
            "issuer": issuer,
            "authorization_endpoint": f"{prefix}/authorize",
            "token_endpoint": f"{prefix}/token",
            "revocation_endpoint": f"{prefix}/revoke",
            "introspection_endpoint": f"{prefix}/introspect",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": methods,
            "token_endpoint_auth_methods_supported": [
                "none",
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": list(self.config.supported_scopes),
        }
        if self.config.allow_dynamic_client_registration:
            meta["registration_endpoint"] = f"{prefix}/register"
        if self.id_provider is not None and (self.id_provider.enabled or self.id_provider.private_key):
            jwks_path = getattr(self.id_provider, "jwks_path", "/.well-known/jwks.json")
            meta["jwks_uri"] = f"{issuer}{jwks_path}"
        return meta

    def build_protected_resource_metadata(
        self,
        base_url: str = "",
        resource_path: str = "",
    ) -> dict[str, Any]:
        issuer = self._effective_issuer(base_url)
        clean_path = (resource_path or "").strip("/")
        if clean_path:
            resource = f"{issuer}/{clean_path}"
        elif self.config.resource_urls:
            resource = self.config.resource_urls[0]
        else:
            resource = issuer
        return {
            "resource": resource,
            "authorization_servers": [issuer],
            "scopes_supported": list(self.config.supported_scopes),
            "bearer_methods_supported": ["header"],
        }

    # ── Dynamic Client Registration (RFC 7591) ──────────────────────────────

    async def register_client(
        self,
        payload: dict[str, Any],
        *,
        bypass_dcr_flag: bool = False,
    ) -> tuple[OAuth2Client, str | None]:
        if not bypass_dcr_flag and not self.config.allow_dynamic_client_registration:
            raise OAuth2ProtocolError(
                "access_denied",
                "Dynamic client registration is disabled.",
                status_code=status.HTTP_403_FORBIDDEN,
            )

        raw_uris = payload.get("redirect_uris")
        if not isinstance(raw_uris, list) or not raw_uris:
            raise OAuth2ProtocolError(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty list of valid URIs.",
            )
        redirect_uris = [str(u).strip() for u in raw_uris if str(u).strip()]
        if not redirect_uris or not all(_is_valid_redirect_uri(u) for u in redirect_uris):
            raise OAuth2ProtocolError(
                "invalid_redirect_uri",
                "One or more redirect_uris are invalid or use a disallowed scheme.",
            )

        auth_method = str(payload.get("token_endpoint_auth_method") or "none").strip()
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            raise OAuth2ProtocolError(
                "invalid_client_metadata",
                f"Unsupported token_endpoint_auth_method: {auth_method}",
            )

        grant_types = payload.get("grant_types") or ["authorization_code", "refresh_token"]
        response_types = payload.get("response_types") or ["code"]
        requested_scopes = _parse_scopes(payload.get("scope"))
        scopes = self._filter_scopes(requested_scopes) if requested_scopes else list(self.config.default_scopes)

        client_id = str(payload.get("client_id") or f"cli_{_generate_opaque(16)}")
        raw_secret: str | None = None
        secret_hash: str | None = None
        if auth_method != "none":
            raw_secret = f"cs_{_generate_opaque(32)}"
            secret_hash = _sha256_hex(raw_secret)

        client = OAuth2Client(
            client_id=client_id,
            client_name=str(payload.get("client_name") or "").strip()[:120],
            redirect_uris=redirect_uris,
            grant_types=[str(g) for g in grant_types],
            response_types=[str(r) for r in response_types],
            token_endpoint_auth_method=auth_method,
            client_secret_hash=secret_hash,
            scopes=scopes,
        )
        saved = await self.store.save_client(client)
        self._emit(
            AuthEventNames.OAUTH2_CLIENT_REGISTERED,
            {"clientId": saved.client_id, "clientName": saved.client_name},
        )
        return saved, raw_secret

    # ── Authorization & Consent Flow ────────────────────────────────────────

    async def create_authorization_request(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        response_type: str = "code",
        scope: str | None = None,
        state: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        resource: str | None = None,
        base_url: str = "",
    ) -> tuple[OAuth2PendingAuth, str]:
        if response_type != "code":
            raise OAuth2ProtocolError(
                "unsupported_response_type",
                "Only response_type='code' is supported (OAuth 2.1).",
            )
        client = await self.store.get_client(client_id)
        if client is None:
            raise OAuth2ProtocolError("invalid_client", "Unknown client_id.")

        if not redirect_uri or redirect_uri not in client.redirect_uris:
            raise OAuth2ProtocolError(
                "invalid_redirect_uri",
                "redirect_uri does not match any registered URI for this client.",
            )

        method = (code_challenge_method or "S256").upper()
        if self.config.require_pkce and not code_challenge:
            raise OAuth2ProtocolError(
                "invalid_request",
                "code_challenge is required (PKCE S256).",
            )
        if code_challenge:
            if method == "PLAIN" and not self.config.allow_plain_pkce:
                raise OAuth2ProtocolError(
                    "invalid_request",
                    "PKCE code_challenge_method 'plain' is disabled; use 'S256'.",
                )
            if method not in ("S256", "PLAIN"):
                raise OAuth2ProtocolError(
                    "invalid_request",
                    f"Unsupported code_challenge_method: {code_challenge_method}",
                )

        scopes = self._filter_scopes(_parse_scopes(scope))
        request_id = f"req_{_generate_opaque(24)}"
        pending = OAuth2PendingAuth(
            request_id=request_id,
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method=method,
            resource=resource,
            expires_at=_now() + self.config.auth_request_ttl,
        )
        await self.store.save_pending_auth(pending)
        consent_redirect = _build_redirect_url(
            self._effective_consent_url(base_url),
            request_id=request_id,
        )
        return pending, consent_redirect

    async def get_pending_authorization(self, request_id: str) -> dict[str, Any]:
        pending = await self.store.get_pending_auth(request_id)
        if pending is None:
            raise OAuth2ProtocolError(
                "invalid_request",
                "Authorization request not found or expired.",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        client = await self.store.get_client(pending.client_id)
        if client is None:
            raise OAuth2ProtocolError(
                "invalid_client",
                "OAuth client no longer exists.",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return {
            "requestId": pending.request_id,
            "client": client.to_api_dict(),
            "redirectUri": pending.redirect_uri,
            "scopes": list(pending.scopes),
            "resource": pending.resource,
            "expiresAt": pending.expires_at,
        }

    async def approve_authorization(
        self,
        request_id: str,
        user: AuthUser,
        approved_scopes: list[str] | None = None,
    ) -> str:
        pending = await self.store.get_pending_auth(request_id)
        if pending is None:
            raise OAuth2ProtocolError(
                "invalid_request",
                "Authorization request not found or expired.",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        if approved_scopes is not None:
            requested_set = set(pending.scopes)
            scopes = [s for s in _parse_scopes(approved_scopes) if s in requested_set]
            if not scopes:
                scopes = list(pending.scopes)
        else:
            scopes = list(pending.scopes)

        raw_code = _generate_opaque(32)
        auth_code = OAuth2AuthCode(
            code_hash=_sha256_hex(raw_code),
            client_id=pending.client_id,
            user_id=user.sub,
            user_email=user.email,
            redirect_uri=pending.redirect_uri,
            scopes=scopes,
            code_challenge=pending.code_challenge,
            code_challenge_method=pending.code_challenge_method,
            resource=pending.resource,
            expires_at=_now() + self.config.auth_code_ttl,
        )
        await self.store.save_auth_code(auth_code)
        await self.store.delete_pending_auth(request_id)

        self._emit(
            AuthEventNames.OAUTH2_AUTHORIZATION_APPROVED,
            {
                "clientId": pending.client_id,
                "userId": user.sub,
                "scopes": scopes,
            },
        )
        return _build_redirect_url(
            pending.redirect_uri,
            code=raw_code,
            state=pending.state,
        )

    async def deny_authorization(
        self,
        request_id: str,
        user: AuthUser | None = None,
    ) -> str:
        pending = await self.store.get_pending_auth(request_id)
        if pending is None:
            raise OAuth2ProtocolError(
                "invalid_request",
                "Authorization request not found or expired.",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        await self.store.delete_pending_auth(request_id)
        self._emit(
            AuthEventNames.OAUTH2_AUTHORIZATION_DENIED,
            {
                "clientId": pending.client_id,
                "userId": user.sub if user else None,
            },
        )
        return _build_redirect_url(
            pending.redirect_uri,
            error="access_denied",
            error_description="User denied authorization",
            state=pending.state,
        )

    # ── Token Issuance, Rotation & Reuse Detection ──────────────────────────

    async def _issue_token_pair(
        self,
        *,
        client_id: str,
        user_id: str,
        user_email: str,
        scopes: list[str],
        resource: str | None,
        family_id: str | None = None,
        base_url: str = "",
    ) -> dict[str, Any]:
        now = _now()
        fam = family_id or f"fam_{_generate_opaque(16)}"
        refresh_raw = _generate_opaque(32)
        access_exp = now + self.config.access_token_ttl
        refresh_exp = now + self.config.refresh_token_ttl

        if self.config.issue_jwt_access_tokens and self._idp_keypair is not None and self.id_provider is not None:
            priv_pem, _ = self._idp_keypair
            issuer = self._effective_issuer(base_url)
            claims: dict[str, Any] = {
                "sub": user_id,
                "email": user_email,
                "client_id": client_id,
                "scope": " ".join(scopes),
                "iss": issuer,
                "iat": int(now),
                "exp": int(access_exp),
                "jti": _generate_opaque(12),
                "token_use": "access",
            }
            if resource:
                claims["aud"] = resource
            kid = getattr(self.id_provider, "kid", "provisioner-key-1")
            access_raw = jwt.encode(
                claims, priv_pem, algorithm="RS256", headers={"kid": kid}
            )
        else:
            access_raw = _generate_opaque(32)
            await self.store.save_token(
                OAuth2TokenRecord(
                    token_hash=_sha256_hex(access_raw),
                    token_type="access",
                    family_id=fam,
                    client_id=client_id,
                    user_id=user_id,
                    user_email=user_email,
                    scopes=list(scopes),
                    resource=resource,
                    expires_at=access_exp,
                )
            )

        await self.store.save_token(
            OAuth2TokenRecord(
                token_hash=_sha256_hex(refresh_raw),
                token_type="refresh",
                family_id=fam,
                client_id=client_id,
                user_id=user_id,
                user_email=user_email,
                scopes=list(scopes),
                resource=resource,
                expires_at=refresh_exp,
            )
        )

        self._emit(
            AuthEventNames.OAUTH2_TOKEN_ISSUED,
            {
                "clientId": client_id,
                "userId": user_id,
                "scopes": list(scopes),
                "familyId": fam,
            },
        )
        return {
            "access_token": access_raw,
            "token_type": "Bearer",
            "expires_in": self.config.access_token_ttl,
            "refresh_token": refresh_raw,
            "scope": " ".join(scopes),
        }

    async def exchange_authorization_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        client_secret: str | None = None,
        resource: str | None = None,
        base_url: str = "",
    ) -> dict[str, Any]:
        if not code:
            raise OAuth2ProtocolError("invalid_request", "code is required.")
        client = await self.store.get_client(client_id)
        if client is None:
            raise OAuth2ProtocolError(
                "invalid_client",
                "Unknown client_id.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        self._verify_client_auth(client, client_secret)

        auth_code = await self.store.consume_auth_code(_sha256_hex(code))
        if auth_code is None:
            raise OAuth2ProtocolError(
                "invalid_grant",
                "Authorization code is invalid, expired, or already used.",
            )
        if auth_code.client_id != client.client_id:
            raise OAuth2ProtocolError("invalid_grant", "Authorization code client mismatch.")
        if redirect_uri and redirect_uri != auth_code.redirect_uri:
            raise OAuth2ProtocolError("invalid_grant", "redirect_uri mismatch.")

        if auth_code.code_challenge:
            if not self.verify_pkce(
                code_verifier or "",
                auth_code.code_challenge,
                auth_code.code_challenge_method,
            ):
                raise OAuth2ProtocolError(
                    "invalid_grant",
                    "Invalid PKCE code_verifier.",
                )
        elif self.config.require_pkce:
            raise OAuth2ProtocolError(
                "invalid_grant",
                "PKCE code_challenge was not present in authorization request.",
            )

        return await self._issue_token_pair(
            client_id=client.client_id,
            user_id=auth_code.user_id,
            user_email=auth_code.user_email,
            scopes=auth_code.scopes,
            resource=resource or auth_code.resource,
            base_url=base_url,
        )

    async def exchange_refresh_token(
        self,
        *,
        refresh_token: str,
        client_id: str,
        client_secret: str | None = None,
        scope: str | None = None,
        resource: str | None = None,
        base_url: str = "",
        skip_client_auth: bool = False,
    ) -> dict[str, Any]:
        if not refresh_token:
            raise OAuth2ProtocolError("invalid_request", "refresh_token is required.")
        client = await self.store.get_client(client_id)
        if client is None:
            raise OAuth2ProtocolError(
                "invalid_client",
                "Unknown client_id.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        if not skip_client_auth:
            self._verify_client_auth(client, client_secret)

        token_hash = _sha256_hex(refresh_token)
        rec = await self.store.get_token(token_hash, include_revoked=True)
        if rec is None or rec.token_type != "refresh":
            raise OAuth2ProtocolError("invalid_grant", "Invalid or expired refresh_token.")
        if rec.client_id != client.client_id:
            raise OAuth2ProtocolError("invalid_grant", "refresh_token client mismatch.")
        if rec.revoked:
            # OAuth 2.1 replay protection: revoke the whole token family
            await self.store.revoke_token_family(rec.family_id)
            self._emit(
                AuthEventNames.OAUTH2_TOKEN_REVOKED,
                {
                    "clientId": rec.client_id,
                    "userId": rec.user_id,
                    "familyId": rec.family_id,
                    "reason": "refresh_token_reuse",
                },
            )
            raise OAuth2ProtocolError(
                "invalid_grant",
                "Refresh token reuse detected; token family revoked.",
            )

        requested = _parse_scopes(scope)
        if requested:
            granted_set = set(rec.scopes)
            if not set(requested).issubset(granted_set):
                raise OAuth2ProtocolError(
                    "invalid_scope",
                    "Requested scope exceeds originally granted scopes.",
                )
            scopes = requested
        else:
            scopes = list(rec.scopes)

        if self.config.rotate_refresh_tokens:
            await self.store.revoke_token(token_hash)

        return await self._issue_token_pair(
            client_id=client.client_id,
            user_id=rec.user_id,
            user_email=rec.user_email,
            scopes=scopes,
            resource=resource or rec.resource,
            family_id=rec.family_id,
            base_url=base_url,
        )

    # ── Revocation (RFC 7009) & Introspection (RFC 7662) ────────────────────

    async def revoke_token(
        self,
        token: str,
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        skip_client_auth: bool = False,
    ) -> None:
        if client_id and not skip_client_auth:
            client = await self.store.get_client(client_id)
            if client is not None and client.client_secret_hash:
                self._verify_client_auth(client, client_secret)
        if not token:
            return
        token_hash = _sha256_hex(token)
        rec = await self.store.get_token(token_hash, include_revoked=True)
        if rec is None:
            return
        if client_id and rec.client_id != client_id:
            return
        revoked = await self.store.revoke_token(token_hash)
        if revoked:
            self._emit(
                AuthEventNames.OAUTH2_TOKEN_REVOKED,
                {
                    "clientId": rec.client_id,
                    "userId": rec.user_id,
                    "tokenType": rec.token_type,
                },
            )

    async def verify_access_token(
        self,
        raw_token: str,
        *,
        required_scopes: list[str] | None = None,
        expected_resource: str | None = None,
    ) -> OAuth2TokenRecord | None:
        if not raw_token:
            return None

        rec: OAuth2TokenRecord | None = None
        if self.config.issue_jwt_access_tokens and self._idp_keypair is not None and "." in raw_token:
            _, pub_pem = self._idp_keypair
            try:
                opts = {"verify_aud": False}
                payload = jwt.decode(raw_token, pub_pem, algorithms=["RS256"], options=opts)
                if payload.get("token_use") not in (None, "access"):
                    return None
                rec = OAuth2TokenRecord(
                    token_hash=_sha256_hex(raw_token),
                    token_type="access",
                    family_id=str(payload.get("jti") or ""),
                    client_id=str(payload.get("client_id") or ""),
                    user_id=str(payload.get("sub") or ""),
                    user_email=str(payload.get("email") or ""),
                    scopes=_parse_scopes(payload.get("scope")),
                    resource=payload.get("aud") if isinstance(payload.get("aud"), str) else None,
                    expires_at=float(payload["exp"]),
                    revoked=False,
                )
            except jwt.PyJWTError:
                return None
        else:
            rec = await self.store.get_token(_sha256_hex(raw_token))
            if rec is None or rec.token_type != "access":
                return None

        if expected_resource and rec.resource and rec.resource != expected_resource:
            return None
        if required_scopes:
            if not set(required_scopes).issubset(set(rec.scopes)):
                return None
        return rec

    async def introspect_token(self, raw_token: str) -> dict[str, Any]:
        if not raw_token:
            return {"active": False}
        rec = await self.verify_access_token(raw_token)
        if rec is None:
            cand = await self.store.get_token(_sha256_hex(raw_token))
            if cand is None or cand.token_type != "refresh":
                return {"active": False}
            rec = cand
        out: dict[str, Any] = {
            "active": True,
            "scope": " ".join(rec.scopes),
            "client_id": rec.client_id,
            "username": rec.user_email,
            "token_type": rec.token_type,
            "sub": rec.user_id,
            "exp": int(rec.expires_at),
            "iat": int(rec.created_at),
        }
        if rec.resource:
            out["aud"] = rec.resource
        return out


# ---------------------------------------------------------------------------
# FastAPI Router, Mount Helper & Bearer Scope Dependency
# ---------------------------------------------------------------------------


def _extract_client_credentials(
    request: Request,
    form_data: dict[str, Any],
) -> tuple[str, str | None]:
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            cid, sep, secret = decoded.partition(":")
            if sep:
                return cid, secret
        except Exception:
            pass
    client_id = str(form_data.get("client_id") or "").strip()
    client_secret = form_data.get("client_secret")
    secret_str = str(client_secret) if client_secret is not None and str(client_secret) != "" else None
    return client_id, secret_str


def build_oauth2_server_router(
    service: OAuth2ServerService,
    *,
    auth_dependency: Any = None,
) -> APIRouter:
    """Build the FastAPI APIRouter for OAuth 2.1 endpoints (mounted under ``oauth_prefix``)."""
    router = APIRouter(tags=["oauth2-server"])
    user_dep = auth_dependency or require_auth

    @router.post("/register", status_code=status.HTTP_201_CREATED)
    async def register_client(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return _oauth_error("invalid_client_metadata", "Request body must be valid JSON.")
        if not isinstance(body, dict):
            return _oauth_error("invalid_client_metadata", "Request body must be a JSON object.")
        try:
            client, raw_secret = await service.register_client(body)
        except OAuth2ProtocolError as exc:
            return exc.to_response()

        resp: dict[str, Any] = {
            "client_id": client.client_id,
            "client_id_issued_at": int(client.created_at),
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "grant_types": client.grant_types,
            "response_types": client.response_types,
            "token_endpoint_auth_method": client.token_endpoint_auth_method,
            "scope": " ".join(client.scopes),
        }
        if raw_secret is not None:
            resp["client_secret"] = raw_secret
            resp["client_secret_expires_at"] = 0
        return JSONResponse(status_code=status.HTTP_201_CREATED, content=resp)

    @router.get("/authorize")
    async def authorize(
        request: Request,
        client_id: str,
        redirect_uri: str,
        response_type: str = "code",
        scope: str | None = None,
        state: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        resource: str | None = None,
    ) -> Any:
        base_url = str(request.base_url).rstrip("/")
        try:
            _, consent_redirect = await service.create_authorization_request(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                scope=scope,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                base_url=base_url,
            )
            return RedirectResponse(url=consent_redirect, status_code=status.HTTP_302_FOUND)
        except OAuth2ProtocolError as exc:
            return exc.to_response()

    @router.get("/consent/{request_id}")
    async def get_consent(
        request_id: str,
        _user: AuthUser = Depends(user_dep),
    ) -> Any:
        try:
            return await service.get_pending_authorization(request_id)
        except OAuth2ProtocolError as exc:
            return exc.to_response()

    @router.post("/consent/{request_id}")
    async def submit_consent(
        request_id: str,
        request: Request,
        user: AuthUser = Depends(user_dep),
    ) -> Any:
        try:
            body = await request.json()
        except Exception:
            return _oauth_error("invalid_request", "Body must be valid JSON.")
        decision = str((body or {}).get("decision") or "").strip().lower()
        try:
            if decision == "approve":
                scopes = body.get("scopes") if isinstance(body, dict) else None
                redirect_url = await service.approve_authorization(
                    request_id, user, approved_scopes=scopes
                )
            elif decision == "deny":
                redirect_url = await service.deny_authorization(request_id, user)
            else:
                return _oauth_error(
                    "invalid_request",
                    "decision must be 'approve' or 'deny'.",
                )
            return {"redirectUrl": redirect_url}
        except OAuth2ProtocolError as exc:
            return exc.to_response()

    @router.post("/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        form = await request.form()
        data = dict(form)
        grant_type = str(data.get("grant_type") or "").strip()
        client_id, client_secret = _extract_client_credentials(request, data)
        base_url = str(request.base_url).rstrip("/")

        try:
            if grant_type == "authorization_code":
                result = await service.exchange_authorization_code(
                    code=str(data.get("code") or ""),
                    client_id=client_id,
                    redirect_uri=str(data.get("redirect_uri") or ""),
                    code_verifier=str(data.get("code_verifier") or "") or None,
                    client_secret=client_secret,
                    resource=str(data.get("resource") or "") or None,
                    base_url=base_url,
                )
            elif grant_type == "refresh_token":
                result = await service.exchange_refresh_token(
                    refresh_token=str(data.get("refresh_token") or ""),
                    client_id=client_id,
                    client_secret=client_secret,
                    scope=str(data.get("scope") or "") or None,
                    resource=str(data.get("resource") or "") or None,
                    base_url=base_url,
                )
            else:
                return _oauth_error(
                    "unsupported_grant_type",
                    f"Unsupported grant_type: {grant_type or '(missing)'}",
                )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content=result,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        except OAuth2ProtocolError as exc:
            return exc.to_response()

    @router.post("/revoke")
    async def revoke_endpoint(request: Request) -> JSONResponse:
        form = await request.form()
        data = dict(form)
        token = str(data.get("token") or "")
        client_id, client_secret = _extract_client_credentials(request, data)
        try:
            await service.revoke_token(
                token,
                client_id=client_id or None,
                client_secret=client_secret,
            )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={},
                headers={"Cache-Control": "no-store"},
            )
        except OAuth2ProtocolError as exc:
            return exc.to_response()

    @router.post("/introspect")
    async def introspect_endpoint(request: Request) -> JSONResponse:
        form = await request.form()
        data = dict(form)
        client_id, client_secret = _extract_client_credentials(request, data)
        auth_header = request.headers.get("authorization") or ""
        authorized = False
        if client_id:
            client = await service.store.get_client(client_id)
            if client is not None:
                try:
                    service._verify_client_auth(client, client_secret)
                    authorized = True
                except OAuth2ProtocolError as exc:
                    return exc.to_response()
        elif auth_header.lower().startswith("bearer "):
            tok = await service.verify_access_token(auth_header[7:].strip())
            authorized = tok is not None

        if not authorized:
            return _oauth_error(
                "invalid_client",
                "Client credentials or valid Bearer token required for introspection.",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        result = await service.introspect_token(str(data.get("token") or ""))
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=result,
            headers={"Cache-Control": "no-store"},
        )

    return router


def mount_oauth2_server(
    app: FastAPI,
    service: OAuth2ServerService,
    *,
    auth_dependency: Any = None,
) -> None:
    """Mount OAuth 2.1 endpoints plus root RFC 8414 / RFC 9728 discovery routes."""

    @app.get("/.well-known/oauth-authorization-server", tags=["oauth2-discovery"])
    async def oauth_as_metadata(request: Request) -> dict[str, Any]:
        return service.build_authorization_server_metadata(str(request.base_url).rstrip("/"))

    @app.get("/.well-known/oauth-protected-resource", tags=["oauth2-discovery"])
    async def oauth_pr_metadata(request: Request) -> dict[str, Any]:
        return service.build_protected_resource_metadata(str(request.base_url).rstrip("/"))

    @app.get("/.well-known/oauth-protected-resource/{resource_path:path}", tags=["oauth2-discovery"])
    async def oauth_pr_metadata_subpath(resource_path: str, request: Request) -> dict[str, Any]:
        return service.build_protected_resource_metadata(
            str(request.base_url).rstrip("/"), resource_path
        )

    app.include_router(
        build_oauth2_server_router(service, auth_dependency=auth_dependency),
        prefix=service.config.oauth_prefix,
    )


def require_oauth2_scopes(
    service: OAuth2ServerService,
    scopes: list[str] | None = None,
    *,
    resource: str | None = None,
) -> Callable[..., Any]:
    """FastAPI dependency that validates an OAuth 2.1 Bearer access token.

    Includes the MCP-compatible ``WWW-Authenticate: Bearer resource_metadata=...``
    challenge header on ``401`` responses.
    """

    async def _dependency(request: Request) -> OAuth2TokenRecord:
        issuer = service._effective_issuer(str(request.base_url).rstrip("/"))
        meta_url = f"{issuer}/.well-known/oauth-protected-resource"
        auth_header = request.headers.get("authorization") or ""
        if not auth_header.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer access token",
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{meta_url}"'
                },
            )
        raw_token = auth_header[7:].strip()
        rec = await service.verify_access_token(
            raw_token,
            expected_resource=resource,
        )
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired access token",
                headers={
                    "WWW-Authenticate": f'Bearer error="invalid_token", resource_metadata="{meta_url}"'
                },
            )
        if scopes and not set(scopes).issubset(set(rec.scopes)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient scope; required: {' '.join(scopes)}",
                headers={
                    "WWW-Authenticate": (
                        f'Bearer error="insufficient_scope", scope="{" ".join(scopes)}", '
                        f'resource_metadata="{meta_url}"'
                    )
                },
            )
        return rec

    return _dependency


__all__ = [
    "OAuth2ServerConfig",
    "OAuth2Client",
    "OAuth2PendingAuth",
    "OAuth2AuthCode",
    "OAuth2TokenRecord",
    "OAuth2ProtocolError",
    "OAuth2ServerStore",
    "InMemoryOAuth2ServerStore",
    "SqliteOAuth2ServerStore",
    "OAuth2ServerService",
    "build_oauth2_server_router",
    "mount_oauth2_server",
    "require_oauth2_scopes",
]
