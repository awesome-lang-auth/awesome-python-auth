"""Admin router for awesome-python-auth.

Provides a ``build_admin_router()`` factory that returns a FastAPI ``APIRouter``
exposing a protected admin REST API and a bundled SPA for managing users, sessions,
roles, tenants, API keys, webhooks, and application settings.

Access control
--------------
Three access policies mirror ``awesome-node-auth``'s ``AdminAccessPolicy``:

- ``"is-admin-flag"`` *(default)* — only users with ``AuthUser.is_admin == True``.
- ``"first-user"`` — only the user with the lexicographically smallest ID.
- ``"open"`` — no restriction; useful behind a VPN / IP allow-list.

Panel and sign-in
-----------------
``GET <prefix>`` serves ``ui_assets/admin.html`` with the runtime configuration
read by ``admin.js`` injected as ``window.__ADMIN_CONFIG__`` (the mount prefix
as ``base``, ``sessionBased: true`` and the ``feat*`` tab flags), and with
absolute links to ``<prefix>/assets/admin.css`` and ``<prefix>/assets/admin.js``,
which the router serves without authentication.  The sign-in form is left in
the page unless the request carries a session that passes the access policy.

``POST <prefix>/login`` signs in with ``{"email", "password"}`` through the same
code path as ``POST <api_prefix>/login`` (same session, same cookies), refusing
users who fail the access policy or have two-factor authentication enabled;
``POST <prefix>/logout`` revokes the session and clears the cookies like
``POST <api_prefix>/logout``.  Both answer errors as ``{"error": "..."}``.

Usage::

    from awesome_python_auth import build_admin_router, AuthConfig

    app.include_router(
        build_admin_router(
            config=config,
            user_store=user_store,
            session_store=None,       # optional
            rbac_store=None,          # optional
            tenant_store=None,        # optional
            settings_store=None,      # optional
            access_policy="is-admin-flag",
        ),
        prefix="/admin",
    )
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from html import escape as _html_escape
from pathlib import Path
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials

from .dependencies import _bearer_scheme, get_current_user
from .events import AuthEventNames
from .models import AuthUser, SessionInfo, SettingsStore, StoredUser, UserStore
from .router import (
    _authenticate_password,
    _create_login_session,
    _end_request_session,
    _event_email,
    _request_event_context,
    _write_session_cookies,
)

_ASSETS_DIR = Path(__file__).parent / "ui_assets"

logger = logging.getLogger(__name__)

# Markers in ui_assets/admin.html replaced by _render_admin_html().
_LOGIN_START = "<!--LOGIN_START-->"
_LOGIN_END = "<!--LOGIN_END-->"
_ASSETS_BASE_PLACEHOLDER = "{{ADMIN_ASSETS_BASE}}"
_CONFIG_PLACEHOLDER = "{{ADMIN_CONFIG_JSON}}"
_PLACEHOLDER_RE = re.compile(r"\{\{(ADMIN_ASSETS_BASE|ADMIN_CONFIG_JSON)\}\}")

_NO_STORE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}
_ASSET_CACHE_HEADERS = {"Cache-Control": "public, max-age=3600"}

# ---------------------------------------------------------------------------
# Access-policy type
# ---------------------------------------------------------------------------

AdminAccessPolicy = str  # "is-admin-flag" | "first-user" | "open"


# ---------------------------------------------------------------------------
# Guard helper
# ---------------------------------------------------------------------------

async def _check_admin(
    user: AuthUser | None,
    user_store: UserStore,
    access_policy: AdminAccessPolicy,
) -> AuthUser:
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")

    if access_policy == "open":
        return user

    if access_policy == "is-admin-flag":
        if not user.is_admin:
            raise HTTPException(status_code=403, detail="Admin privileges required")
        return user

    if access_policy == "first-user":
        # The first user is the one with the smallest ID lexicographically
        all_users = await user_store.list_all_users(offset=0, limit=1)
        if not all_users:
            raise HTTPException(status_code=403, detail="No users found")
        first = min((u.id for u in all_users), default=None)
        if user.sub != first:
            raise HTTPException(status_code=403, detail="Admin privileges required")
        return user

    raise HTTPException(status_code=403, detail="Unknown access policy")


def _is_json_content_type(value: str | None) -> bool:
    """Return True when FastAPI would parse a body with this Content-Type as JSON.

    Mirrors FastAPI's request-body rule: a missing header, ``application/json``
    or any ``application/*+json`` subtype.
    """
    if not value:
        return True
    media_type = value.split(";", 1)[0].strip().lower()
    maintype, _, subtype = media_type.partition("/")
    return maintype == "application" and (subtype == "json" or subtype.endswith("+json"))


# ---------------------------------------------------------------------------
# Panel HTML
# ---------------------------------------------------------------------------


def _render_admin_html(
    template: str,
    *,
    base: str,
    config: dict[str, Any],
    show_login: bool,
) -> str:
    """Render ``admin.html``: inject *config*, absolute asset URLs, login block.

    *base* is the mount path of the admin router without a trailing slash.
    The sign-in block between the ``LOGIN_START`` / ``LOGIN_END`` markers is
    kept only when *show_login* is true.  Raises :class:`RuntimeError` when
    the template lacks one of the markers, rather than serving a half-rendered
    page.
    """
    if (
        template.count(_LOGIN_START) != 1
        or template.count(_LOGIN_END) != 1
        or template.index(_LOGIN_END) < template.index(_LOGIN_START)
        or template.count(_CONFIG_PLACEHOLDER) != 1
        or _ASSETS_BASE_PLACEHOLDER not in template
    ):
        raise RuntimeError(
            "admin.html is missing the markers build_admin_router relies on "
            f"({_LOGIN_START}, {_LOGIN_END}, {_CONFIG_PLACEHOLDER}, {_ASSETS_BASE_PLACEHOLDER})"
        )

    start = template.index(_LOGIN_START)
    end = template.index(_LOGIN_END) + len(_LOGIN_END)
    if show_login:
        html = template[:start] + template[start + len(_LOGIN_START):end - len(_LOGIN_END)] + template[end:]
    else:
        html = template[:start] + template[end:]

    # json.dumps escapes quotes and non-ASCII; "<" is escaped too so that the
    # JSON cannot close the surrounding <script> element.
    config_json = json.dumps(config).replace("<", "\\u003c")
    assets_base = _html_escape(base + "/assets", quote=True)
    replacements = {"ADMIN_ASSETS_BASE": assets_base, "ADMIN_CONFIG_JSON": config_json}
    # One pass, so injected values are never scanned for placeholders.
    return _PLACEHOLDER_RE.sub(lambda m: replacements[m.group(1)], html)


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_admin_router(
    *,
    config: Any,
    user_store: UserStore,
    session_store: Any = None,
    rbac_store: Any = None,
    tenant_store: Any = None,
    settings_store: SettingsStore | None = None,
    linked_accounts_store: Any = None,
    api_key_store: Any = None,
    webhook_store: Any = None,
    access_policy: AdminAccessPolicy = "is-admin-flag",
    event_bus: Any = None,
    base_url: str | None = None,
) -> APIRouter:
    """Return a configured admin :class:`fastapi.APIRouter`.

    Routes (relative to the prefix the router is mounted under):

    - ``GET ""`` and ``GET "/"`` — the admin panel (HTML, never 401/403).
    - ``GET /assets/admin.js`` and ``GET /assets/admin.css`` — its static
      assets, served without authentication.
    - ``POST /login`` and ``POST /logout`` — session sign-in and sign-out for
      the panel (see the module docstring).
    - ``/api/...`` — the admin REST API, guarded by *access_policy*.

    Parameters
    ----------
    config:
        The :class:`~awesome_python_auth.config.AuthConfig` for the application.
    user_store:
        The :class:`~awesome_python_auth.models.UserStore` implementation.
    session_store:
        Optional — enables the Sessions tab.
    rbac_store:
        Optional :class:`~awesome_python_auth.rebac.RolesPermissionsStore` —
        enables the Roles & Permissions tab and user-role assignment endpoints.
    tenant_store:
        Optional :class:`~awesome_python_auth.tenants.TenantStore` —
        enables the Tenants tab.
    settings_store:
        Optional :class:`~awesome_python_auth.models.SettingsStore` —
        backs ``GET``/``PUT /api/settings``.  The panel's Control tab stays
        hidden: it also calls ``PATCH /api/settings/ui``, not provided here.
    linked_accounts_store:
        Optional :class:`~awesome_python_auth.linked_accounts.LinkedAccountsStore` —
        enables linked-accounts display per user.
    api_key_store:
        Optional — backs ``GET /api/api-keys`` and
        ``DELETE /api/api-keys/{key_id}``.  The panel's API Keys tab stays
        hidden: it also calls endpoints not provided here.
    webhook_store:
        Optional — backs ``GET /api/webhooks``.  The panel's Webhooks tab
        stays hidden: it also calls endpoints not provided here.
    access_policy:
        One of ``"is-admin-flag"`` (default), ``"first-user"``, or ``"open"``.
    event_bus:
        Optional :class:`~awesome_python_auth.events.AuthEventBus` instance
        for auto-publishing admin and role lifecycle events.
    base_url:
        Optional public path of the admin router (for example when a reverse
        proxy rewrites the path).  It becomes ``base`` in the injected
        configuration and the prefix of the asset URLs.  Defaults to the path
        the panel was requested at, without a trailing slash.

    The ``feat*`` flags injected into the page are true only for tabs whose
    ``admin.js`` calls all have an endpoint here: Sessions (*session_store*),
    Roles & Permissions (*rbac_store*), Tenants (*tenant_store*) and linked
    accounts (*linked_accounts_store*).  The Control, API Keys, Webhooks,
    metadata, 2FA-policy, templates and upload tabs stay hidden, because they
    call endpoints this router does not provide.
    """
    router = APIRouter()
    effective_event_bus = event_bus if event_bus is not None else getattr(config, "event_bus", None)

    def _emit(event_name: str, payload: dict[str, Any], request: Request | None) -> None:
        if effective_event_bus is None:
            return
        merged = {**_request_event_context(request), **payload}
        clean = {k: v for k, v in merged.items() if v is not None}
        if isinstance(clean.get("data"), dict):
            clean["data"] = {k: v for k, v in clean["data"].items() if v is not None}
        try:
            effective_event_bus.publish(event_name, clean)
        except Exception:
            logger.exception("AuthEventBus: error publishing %s", event_name)

    def _error(status_code: int, message: str) -> JSONResponse:
        # admin.js reads ``error`` from failed responses.
        return JSONResponse({"error": message}, status_code=status_code)

    # Runtime configuration read by admin.js (window.__ADMIN_CONFIG__).
    feature_flags: dict[str, Any] = {
        "sessionBased": True,
        "featSessions": session_store is not None,
        "featRoles": rbac_store is not None,
        # GET/PUT /api/users/{id}/metadata: not provided.
        "featMetadata": False,
        "featTenants": tenant_store is not None,
        # POST /api/2fa-policy: not provided.
        "feat2faPolicy": False,
        # PATCH /api/settings/ui: not provided.
        "featControl": False,
        "featLinkedAccounts": linked_accounts_store is not None,
        # POST /api/api-keys and DELETE /api/api-keys/{id}/revoke: not provided.
        "featApiKeys": False,
        # POST, PATCH and DELETE /api/webhooks: not provided.
        "featWebhooks": False,
        # /api/templates/*: not provided.
        "featTemplates": False,
        # /api/upload/*: not provided.
        "featUpload": False,
        "uploadBaseUrl": "",
    }

    # ------------------------------------------------------------------
    # Admin guard dependency
    # ------------------------------------------------------------------

    async def admin_user(
        user: AuthUser | None = Depends(get_current_user),
        request: Request = None,  # type: ignore[assignment]
    ) -> AuthUser:
        return await _check_admin(user, user_store, access_policy)

    # ------------------------------------------------------------------
    # Static assets (public)
    # ------------------------------------------------------------------

    @router.get("/assets/admin.js", include_in_schema=False)
    async def admin_js() -> FileResponse:
        return FileResponse(
            _ASSETS_DIR / "admin.js",
            media_type="application/javascript",
            headers=_ASSET_CACHE_HEADERS,
        )

    @router.get("/assets/admin.css", include_in_schema=False)
    async def admin_css() -> FileResponse:
        return FileResponse(
            _ASSETS_DIR / "admin.css",
            media_type="text/css",
            headers=_ASSET_CACHE_HEADERS,
        )

    # ------------------------------------------------------------------
    # Serve admin HTML SPA
    # ------------------------------------------------------------------

    @router.get("/", response_class=HTMLResponse, include_in_schema=False)
    @router.get("", response_class=HTMLResponse, include_in_schema=False)
    async def admin_ui(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    ) -> HTMLResponse:
        html_path = _ASSETS_DIR / "admin.html"
        if not html_path.exists():
            return HTMLResponse("<h1>Admin UI not found</h1>", status_code=404)

        # The page itself never answers 401/403: without a session that passes
        # the access policy it is served with the sign-in form.
        authorized = False
        try:
            user = await get_current_user(request, credentials)
            await _check_admin(user, user_store, access_policy)
            authorized = True
        except HTTPException:
            authorized = False

        base = (base_url if base_url is not None else request.url.path).rstrip("/")
        html = _render_admin_html(
            html_path.read_text(encoding="utf-8"),
            base=base,
            config={"base": base, **feature_flags},
            show_login=not authorized,
        )
        return HTMLResponse(html, headers=_NO_STORE_HEADERS)

    # ------------------------------------------------------------------
    # Session sign-in / sign-out for the panel
    # ------------------------------------------------------------------

    @router.post("/login", include_in_schema=False)
    async def admin_login(request: Request) -> JSONResponse:
        # Parse the body only when it is declared as JSON, as FastAPI does for
        # POST <api_prefix>/login: a cross-site form can send a JSON-looking
        # body as text/plain without a CORS preflight (login CSRF).
        body: Any = None
        if _is_json_content_type(request.headers.get("content-type")):
            try:
                body = await request.json()
            except Exception:
                body = None
        if not isinstance(body, dict):
            return _error(400, "Invalid request body")
        email = body.get("email")
        password = body.get("password")
        if not isinstance(email, str) or not email.strip() or not isinstance(password, str) or not password:
            return _error(400, "Email and password are required")

        # Same credential check as POST <api_prefix>/login.
        stored = await _authenticate_password(user_store, email, password)
        if stored is None:
            fail_data: dict[str, Any] = {"method": "password"}
            email_clean = _event_email(email)
            if email_clean:
                fail_data["email"] = email_clean
            _emit(AuthEventNames.AUTH_LOGIN_FAILED, {"data": fail_data}, request)
            return _error(401, "Invalid credentials")

        # The panel has no second-factor step: never issue a session that
        # skips it.
        if stored.is_totp_enabled:
            return _error(
                403,
                "Two-factor authentication is enabled for this account and the admin "
                "panel cannot complete it. Sign in through the application's login "
                "page, then reopen the admin panel.",
            )

        # Apply the access policy before any session or cookie exists.
        try:
            await _check_admin(stored.to_auth_user(), user_store, access_policy)
        except HTTPException as exc:
            message = exc.detail if isinstance(exc.detail, str) else "Admin privileges required"
            return _error(exc.status_code, message)

        access_token, refresh_token, session = await _create_login_session(
            config, user_store, stored, request
        )
        stored.last_login = datetime.now(timezone.utc)
        await user_store.update(stored)
        _emit(
            AuthEventNames.AUTH_LOGIN_SUCCESS,
            {
                "userId": stored.id,
                "tenantId": getattr(stored, "tenant_id", None),
                "sessionId": session.handle if session else None,
                "data": {"method": "password"},
            },
            request,
        )
        response = JSONResponse({"success": True})
        _write_session_cookies(config, response, access_token, refresh_token)
        return response

    @router.post("/logout", include_in_schema=False)
    async def admin_logout(request: Request) -> JSONResponse:
        response = JSONResponse({"success": True})
        # Same as POST <api_prefix>/logout: revoke the session, clear cookies.
        user_id, handle = await _end_request_session(config, user_store, request, response)
        _emit(
            AuthEventNames.AUTH_LOGOUT,
            {"userId": user_id, "sessionId": handle},
            request,
        )
        return response

    # ------------------------------------------------------------------
    # Health / ping
    # ------------------------------------------------------------------

    @router.get("/api/ping")
    async def ping(admin: AuthUser = Depends(admin_user)) -> dict:
        return {"ok": True, "userId": admin.sub, "email": admin.email}

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    @router.get("/api/users")
    async def list_users(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        users = await user_store.list_all_users(offset=offset, limit=limit)
        total = await user_store.count_users()
        return {
            "users": [_user_to_dict(u) for u in users],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @router.get("/api/users/{user_id}")
    async def get_user(
        user_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        user = await user_store.get_by_id(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        return _user_to_dict(user)

    @router.delete("/api/users/{user_id}", status_code=204)
    async def delete_user(
        user_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        user = await user_store.get_by_id(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        await user_store.delete_sessions_for_user(user_id)
        await user_store.delete(user_id)
        return Response(status_code=204)

    @router.patch("/api/users/{user_id}")
    async def update_user(
        user_id: str,
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        user = await user_store.get_by_id(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        allowed = {"first_name", "last_name", "name", "is_admin", "role", "is_email_verified", "metadata"}
        for key, value in body.items():
            snake = _camel_to_snake(key)
            if snake in allowed:
                setattr(user, snake, value)
        if user.first_name is not None or user.last_name is not None:
            user.name = f"{user.first_name or ''} {user.last_name or ''}".strip() or None
        await user_store.update(user)
        return _user_to_dict(user)

    # ------------------------------------------------------------------
    # Users — linked accounts
    # ------------------------------------------------------------------

    @router.get("/api/users/{user_id}/linked-accounts")
    async def get_user_linked_accounts(
        user_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if linked_accounts_store is None:
            return {"linkedAccounts": []}
        accounts = await linked_accounts_store.get_by_user(user_id)
        return {"linkedAccounts": [a.to_api_dict() for a in accounts]}

    # ------------------------------------------------------------------
    # Users — roles (via RBAC store)
    # ------------------------------------------------------------------

    @router.get("/api/users/{user_id}/roles")
    async def get_user_roles(
        user_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if rbac_store is None:
            return {"roles": []}
        roles = await rbac_store.get_roles_for_user(user_id)
        return {"roles": roles}

    @router.post("/api/users/{user_id}/roles", status_code=201)
    async def add_user_role(
        user_id: str,
        body: dict,
        request: Request = None,  # type: ignore[assignment]
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        role = body.get("role", "")
        tenant_id = body.get("tenantId") or body.get("tenant_id")
        if not role:
            raise HTTPException(status_code=400, detail="role is required")
        await rbac_store.add_role_to_user(user_id, role, tenant_id=tenant_id)
        if effective_event_bus is not None:
            ctx = _request_event_context(request)
            data: dict[str, Any] = {"role": role}
            if access_policy != "open" and admin:
                data["actorId"] = admin.sub
            ev_payload: dict[str, Any] = {
                **ctx,
                "userId": user_id,
                "data": data,
            }
            if tenant_id:
                ev_payload["tenantId"] = tenant_id
            try:
                effective_event_bus.publish(AuthEventNames.ROLE_ASSIGNED, ev_payload)
            except Exception:
                pass
        return {"success": True}

    @router.delete("/api/users/{user_id}/roles/{role}", status_code=204)
    async def remove_user_role(
        user_id: str,
        role: str,
        request: Request = None,  # type: ignore[assignment]
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        await rbac_store.remove_role_from_user(user_id, role)
        if effective_event_bus is not None:
            ctx = _request_event_context(request)
            data: dict[str, Any] = {"role": role}
            if access_policy != "open" and admin:
                data["actorId"] = admin.sub
            try:
                effective_event_bus.publish(
                    AuthEventNames.ROLE_REVOKED,
                    {
                        **ctx,
                        "userId": user_id,
                        "data": data,
                    },
                )
            except Exception:
                pass
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Roles & Permissions
    # ------------------------------------------------------------------

    @router.get("/api/roles")
    async def list_roles(admin: AuthUser = Depends(admin_user)) -> dict:
        if rbac_store is None:
            return {"roles": []}
        role_names = await rbac_store.get_all_roles()
        roles = []
        for name in role_names:
            perms = await rbac_store.get_permissions_for_role(name)
            roles.append({"name": name, "permissions": perms})
        return {"roles": roles}

    @router.post("/api/roles", status_code=201)
    async def create_role(
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        name = body.get("name", "")
        permissions = body.get("permissions", [])
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        await rbac_store.create_role(name, permissions)
        return {"success": True, "name": name}

    @router.delete("/api/roles/{role_name}", status_code=204)
    async def delete_role(
        role_name: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        await rbac_store.delete_role(role_name)
        return Response(status_code=204)

    @router.post("/api/roles/{role_name}/permissions")
    async def add_permission_to_role(
        role_name: str,
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        permission = body.get("permission", "")
        if not permission:
            raise HTTPException(status_code=400, detail="permission is required")
        await rbac_store.add_permission_to_role(role_name, permission)
        return {"success": True}

    @router.delete("/api/roles/{role_name}/permissions/{permission}", status_code=204)
    async def remove_permission_from_role(
        role_name: str,
        permission: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if rbac_store is None:
            raise HTTPException(status_code=501, detail="RBAC store not configured")
        await rbac_store.remove_permission_from_role(role_name, permission)
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    @router.get("/api/sessions")
    async def list_sessions(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        # Use dedicated session_store if provided, otherwise fall back to user_store
        _store = session_store or user_store
        sessions = await _store.list_all_sessions(offset=offset, limit=limit)
        total = await _store.count_active_sessions()
        return {
            "sessions": [_session_to_dict(s) for s in sessions],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @router.delete("/api/sessions/{handle}", status_code=204)
    async def revoke_session(
        handle: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        _store = session_store or user_store
        await _store.delete_session(handle)
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Tenants
    # ------------------------------------------------------------------

    @router.get("/api/tenants")
    async def list_tenants(admin: AuthUser = Depends(admin_user)) -> dict:
        if tenant_store is None:
            return {"tenants": []}
        tenants = await tenant_store.get_all_tenants()
        return {"tenants": [t.to_api_dict() for t in tenants]}

    @router.post("/api/tenants", status_code=201)
    async def create_tenant(
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if tenant_store is None:
            raise HTTPException(status_code=501, detail="Tenant store not configured")
        tenant = await tenant_store.create_tenant(body)
        return tenant.to_api_dict()

    @router.patch("/api/tenants/{tenant_id}")
    async def update_tenant(
        tenant_id: str,
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if tenant_store is None:
            raise HTTPException(status_code=501, detail="Tenant store not configured")
        updated = await tenant_store.update_tenant(tenant_id, body)
        if updated is None:
            raise HTTPException(status_code=404, detail="Tenant not found")
        return updated.to_api_dict()

    @router.delete("/api/tenants/{tenant_id}", status_code=204)
    async def delete_tenant(
        tenant_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if tenant_store is None:
            raise HTTPException(status_code=501, detail="Tenant store not configured")
        await tenant_store.delete_tenant(tenant_id)
        return Response(status_code=204)

    @router.get("/api/tenants/{tenant_id}/users")
    async def get_tenant_users(
        tenant_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if tenant_store is None:
            return {"users": []}
        user_ids = await tenant_store.get_users_for_tenant(tenant_id)
        return {"users": user_ids}

    @router.post("/api/tenants/{tenant_id}/users", status_code=201)
    async def add_user_to_tenant(
        tenant_id: str,
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if tenant_store is None:
            raise HTTPException(status_code=501, detail="Tenant store not configured")
        user_id = body.get("userId", "")
        if not user_id:
            raise HTTPException(status_code=400, detail="userId is required")
        await tenant_store.associate_user_with_tenant(user_id, tenant_id)
        return {"success": True}

    @router.delete("/api/tenants/{tenant_id}/users/{user_id}", status_code=204)
    async def remove_user_from_tenant(
        tenant_id: str,
        user_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if tenant_store is None:
            raise HTTPException(status_code=501, detail="Tenant store not configured")
        await tenant_store.disassociate_user_from_tenant(user_id, tenant_id)
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    @router.get("/api/settings")
    async def get_settings(admin: AuthUser = Depends(admin_user)) -> dict:
        if settings_store is None:
            return {}
        all_keys = [
            "siteName", "logoUrl", "primaryColor", "accentColor",
            "backgroundImageUrl", "loginRedirectUrl", "requireEmailVerification",
            "require2FA", "allowRegistration", "allowedAuthMethods",
        ]
        result: dict[str, Any] = {}
        for key in all_keys:
            val = await settings_store.get(key)
            if val is not None:
                result[key] = val
        return result

    @router.put("/api/settings")
    async def update_settings(
        body: dict,
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if settings_store is None:
            raise HTTPException(status_code=501, detail="Settings store not configured")
        for key, value in body.items():
            await settings_store.set(key, value)
        return {"success": True}

    # ------------------------------------------------------------------
    # API Keys (admin view — list all, hard delete)
    # ------------------------------------------------------------------

    @router.get("/api/api-keys")
    async def list_api_keys(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if api_key_store is None:
            return {"apiKeys": [], "total": 0}
        try:
            keys = await api_key_store.list_all(offset=offset, limit=limit)
        except AttributeError:
            # list_all is optional in ApiKeyStore
            keys = []
        return {"apiKeys": [k.to_api_dict() if hasattr(k, "to_api_dict") else k for k in keys]}

    @router.delete("/api/api-keys/{key_id}", status_code=204)
    async def hard_delete_api_key(
        key_id: str,
        admin: AuthUser = Depends(admin_user),
    ) -> Response:
        if api_key_store is None:
            raise HTTPException(status_code=501, detail="API key store not configured")
        try:
            await api_key_store.delete(key_id)
        except AttributeError:
            await api_key_store.revoke(key_id)
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Webhooks (admin view)
    # ------------------------------------------------------------------

    @router.get("/api/webhooks")
    async def list_webhooks(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        admin: AuthUser = Depends(admin_user),
    ) -> dict:
        if webhook_store is None:
            return {"webhooks": []}
        try:
            hooks = await webhook_store.list_all(offset=offset, limit=limit)
        except AttributeError:
            hooks = []
        return {"webhooks": hooks}

    return router


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _user_to_dict(user: StoredUser) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "firstName": user.first_name,
        "lastName": user.last_name,
        "name": user.name,
        "role": user.role,
        "roles": user.roles or [],
        "permissions": user.permissions or [],
        "isAdmin": user.is_admin,
        "isEmailVerified": user.is_email_verified,
        "isTotpEnabled": user.is_totp_enabled,
        "loginProvider": user.login_provider,
        "phoneNumber": user.phone_number,
        "lastLogin": user.last_login.isoformat() if user.last_login else None,
        "metadata": user.metadata,
        "tenantId": user.tenant_id,
    }


def _session_to_dict(session: Any) -> dict[str, Any]:
    from .models import StoredSession
    return {
        "sessionHandle": session.handle,
        "userId": session.user_id,
        "userAgent": session.user_agent,
        "ipAddress": session.ip_address,
        "createdAt": session.created_at.isoformat() if session.created_at else None,
        "lastActiveAt": session.last_active_at.isoformat() if session.last_active_at else None,
    }


def _camel_to_snake(name: str) -> str:
    import re
    s1 = re.sub("(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub("([a-z0-9])([A-Z])", r"\1_\2", s1).lower()
