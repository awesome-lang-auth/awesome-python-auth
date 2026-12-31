# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.14.0] - 2026-12-31

### Added

- **Social login strategies** (`awesome_python_auth/oauth_strategies.py`): `GoogleStrategy`, `GithubStrategy` and
  `GenericOAuthStrategy`, the counterpart of awesome-node-auth's, given in `AuthConfig.oauth_strategies`. They use PKCE
  `S256` and a `state` bound to the browser by a signed, one-use cookie. `AuthConfig.oauth_error_redirect` sends failed
  logins to a page. The `on_oauth_start` / `on_oauth_callback` hooks work as before for every other provider.
- `AuthConfig.default_register` (default `True`, nothing changes): with `False` and no `on_register` hook,
  `POST /register` is not mounted, as in awesome-node-auth without `defaultRegister`.
- `CsrfMiddleware(protected_prefixes=[...])` checks the application's own cookie-authenticated routes too. Without it,
  as before, only the routes below `api_prefix` are checked.

### Fixed

- `POST /logout` revokes the session of native clients too: it reads `Authorization: Bearer`, the access cookie and
  a `{"refreshToken": "..."}` body, as awesome-node-auth does. Before, only the refresh cookie ended the session and a
  bearer client's refresh token kept working (#19). A rotated refresh token in the body is ignored.

## [1.13.1] - 2026-12-29

### Fixed

- **MCP OAuth confidential client refresh & revocation** (`awesome_python_auth/mcp_oauth_adapter.py`, `awesome_python_auth/oauth2_server.py`):
  - Fixed `500 Internal Server Error` (`client_secret is required for this client.`) when confidential MCP clients (`client_secret_post` / `client_secret_basic`, such as Google Gemini) call `/token` with `grant_type=refresh_token` or `/revoke`. `AwesomeAuthMcpOAuthProvider.exchange_refresh_token()` now forwards `client.client_secret` when present and skips redundant re-validation when the MCP SDK's `ClientAuthenticator` has already authenticated the request; `revoke_token()` likewise relies on the MCP SDK's client auth check.
  - Added `skip_client_auth: bool = False` option to `OAuth2ServerService.exchange_refresh_token()` and `OAuth2ServerService.revoke_token()`.
  - `AwesomeAuthMcpOAuthProvider.load_refresh_token()` now detects revoked refresh-token replay (`include_revoked=True`), revokes the entire token family immediately, emits `OAUTH2_TOKEN_REVOKED`, and preserves `resource` on returned `RefreshToken`.

## [1.13.0] - 2026-12-29

### Added

- **OAuth 2.1 Authorization Server** (`awesome_python_auth/oauth2_server.py`, #24):
  - `OAuth2ServerConfig`, Pydantic models (`OAuth2Client`, `OAuth2PendingAuth`, `OAuth2AuthCode`, `OAuth2TokenRecord`) with camelCase `to_api_dict()` helpers.
  - Abstract `OAuth2ServerStore` interface plus `InMemoryOAuth2ServerStore` and stdlib `SqliteOAuth2ServerStore` (WAL mode, zero extra dependencies).
  - Discovery endpoints: RFC 8414 (`/.well-known/oauth-authorization-server`) and RFC 9728 (`/.well-known/oauth-protected-resource` & `/{resource_path}`).
  - RFC 7591 Dynamic Client Registration (`POST {oauth_prefix}/register`), Authorization Code + PKCE `S256` (`plain` disabled by default), refresh token rotation with reuse/replay detection (revokes token family), RFC 7009 token revocation, and RFC 7662 token introspection.
  - Opaque SHA-256 hashed tokens by default, or RS256 JWT access tokens when paired with `IdProviderConfig`.
  - `build_oauth2_server_router`, `mount_oauth2_server`, and `require_oauth2_scopes` (emits MCP-compatible `WWW-Authenticate: Bearer resource_metadata=...` on `401`).
- **Optional MCP / `FastMCP` adapter** (`awesome_python_auth/mcp_oauth_adapter.py`, #24): `AwesomeAuthMcpOAuthProvider` with lazy `mcp` import.
- **Consent UI & Auth integration** (#24): bundled `ui_assets/oauth-consent.html` + `ui-i18n-keys.json` keys, safe same-origin `?next=` redirect in `ui_assets/login.html`, `AuthEventNames.OAUTH2_*` events, and optional `AuthConfig.oauth2_server`.

## [1.12.0] - 2026-12-04

Version numbers are now kept in step with the rest of the awesome-lang-auth family
(awesome-node-auth, the reference implementation, is at 1.12), so this release follows
1.1.0 directly and, although it is a minor version, it carries **breaking changes**:
read the section below before upgrading. The entries once listed in this file under
version 2 were never published to PyPI and are part of this release.

### BREAKING CHANGES

- The default API prefix is now `/auth` (it was `/api/auth`), the same as every other
  awesome-lang-auth backend (#17). `AuthConfig.api_prefix` and
  `CsrfMiddleware(api_prefix=...)` both default to `/auth`; the new constant
  `DEFAULT_API_PREFIX` holds it. Routes, payloads and cookies are otherwise unchanged.
  To keep the routes of 1.1.0 and earlier, set the prefix explicitly on both:

  ```python
  config = AuthConfig(api_prefix="/api/auth", access_token_secret="...")
  app.add_middleware(CsrfMiddleware, api_prefix="/api/auth")
  ```

  Change both or neither: if `AuthConfig.api_prefix` and `CsrfMiddleware(api_prefix=...)`
  differ, CSRF is not enforced on the auth routes and nothing warns. An app that already
  passes `api_prefix="/api/auth"` to `AuthConfig` only must now pass it to
  `CsrfMiddleware` too. To adopt `/auth`, remove `api_prefix` from both, and point the
  front ends that call `/api/auth/...` to `/auth/...`.

- FastAPI derives OpenAPI `operationId`s from the route path, so with the new default
  they change too (`disable_2fa_api_auth_2fa_disable_post` becomes
  `disable_2fa_auth_2fa_disable_post`) (#17). Clients generated from the OpenAPI
  document keep their method names if you pin `api_prefix="/api/auth"`.

- Apps that mounted `build_ui_router(...)` themselves at `/auth/ui` next to an API at
  `/api/auth` should switch to `mount_ui(app, config)`: `auth.js` derives the API prefix
  from the page URL, so the UI belongs under the API prefix (#17).

- `GET <api_prefix>/ui/config` returns awesome-node-auth's document, byte for byte with
  the defaults: `apiPrefix`, `features`, `ui`, `translations`, `lang` and `headless`, in
  that order (#18).
  - On the auth router it used to return the raw `AuthConfig.ui_config` dict (`{}` by
    default). `ui_config` (or the `"ui_config"` entry of the `settings_store` passed to
    `router()`) is now read as `{"features": {...}, "ui": {...}, "headless": bool}`, and
    other keys are no longer returned. Apps that stored their own data in `ui_config`
    and read it back from this endpoint must serve it from a route of their own.
  - The built-in UI's `/config` and its pages' `window.__AUTH_CONFIG__` gain
    `translations` (`{}`) and `lang` (the `?lang=` parameter, else
    `AuthConfig.mailer.default_lang`, else `"en"`), and leave out the `ui` keys that are
    not set instead of sending `null`.
  - The default `ui.siteName` is `"Awesome Node Auth"`, as on the other backends (it was
    `"Awesome Auth"`), so the built-in pages show that title unless
    `ui_config={"ui": {"siteName": ...}}` sets one.

### Added

- `AuthConfigurator.router()` serves the browser runtime: `GET` (and `HEAD`)
  `<api_prefix>/ui/auth.js` (the awesome-node-auth `auth.js`, byte for byte) and
  `GET <api_prefix>/ui/config` answer as soon as the router is included, at
  `/auth/ui/auth.js` by default and under a custom prefix with it
  (`/api/auth/ui/auth.js`), as on every awesome-lang-auth backend (#18). Without the
  pages, `/ui/login` answers 404 while `auth.js` answers 200. `/ui/config` reports
  `headless` from `ui_config["headless"]` (`false` unless set), as awesome-node-auth
  reports `ui.headless`; SPAs with their own login pages set it. Its `apiPrefix` is the
  prefix the request came through, as awesome-node-auth takes it from `req.baseUrl`:
  `/v1/auth` under `app.include_router(router, prefix="/v1")`, `/api/auth` inside a
  sub-application mounted at `/api`, and a server `root_path` is included.
- `mount_ui(app, config)` mounts the optional built-in pages under `<api_prefix>/ui`
  (`/auth/ui/login` by default) (#17, #18). `auth.js` derives the API prefix from the
  page URL, as on awesome-node-auth. `ui_mount_path(prefix)` returns the mount path.
- `build_ui_router()` and `mount_ui()` take a `settings_store`, read like the router's
  for `/config` and the pages (#18).
- The auth router and the admin router publish identity events automatically (#13).
  Auth router: login success/failure, logout, session rotation, user created/deleted,
  password changed, email verified/changed, 2FA enabled/disabled, OAuth
  success/conflict. Admin router: role assigned/revoked.
- New optional `event_bus` argument on `AuthConfigurator.router()` and
  `build_admin_router()`, and new optional `AuthConfig.event_bus` field (#13). The
  argument wins over the field. The auth router also falls back to
  `AuthConfig.tools.event_bus`, so apps that already pass `AuthTools(event_bus=...)`
  start receiving these events on that bus.
- New event name `AuthEventNames.USER_EMAIL_CHANGED` (`identity.user.email.changed`),
  published on email change (#13).
- `build_admin_router(base_url=...)`: optional public path of the admin router, for
  deployments where a reverse proxy rewrites the path. It becomes `base` in the
  configuration injected into the panel and the prefix of its asset URLs. Defaults to the
  path the panel was requested at (#21).
- `POST <admin_prefix>/login` and `POST <admin_prefix>/logout`, the session sign-in and
  sign-out the admin panel calls. They go through the same code path as
  `POST <api_prefix>/login` and `/logout`: same session, same cookies. The access policy
  is applied before any session exists, so a non-admin gets `403` and no cookie; accounts
  with two-factor authentication enabled are refused, because the panel has no second
  step (sign in through the application, then open the panel) (#21).

### Changed

- `CsrfMiddleware` matches its prefix on whole path segments: with `/auth` it checks
  `/auth` and `/auth/...`, not unrelated routes such as `/authors` (#17).
- The built-in UI app (`build_ui_router()`, which `mount_ui` uses) mounted at
  `<api_prefix>/ui` serves everything under that path, `auth.js` and `/config`
  included, whether it is added before or after the auth router; the router's two
  routes step aside (#18). Its `/config` reports its own `headless` switch (`false`
  when it serves the pages). Another app mounted there, such as a host's `StaticFiles`,
  does not make the router step aside.
- The built-in UI serves the bundled `auth.js` when a custom `ui_assets_dir` has none,
  and answers `HEAD` for it (#18).
- `features.register` in the auth router's `/ui/config` is also `true` when
  `router(on_register=...)` is set, as with awesome-node-auth's `onRegister` (#18). The
  built-in UI's `/config` reads `AuthConfig.on_register` and `ui_config` only.
- The package description names the current client libraries,
  `@awesome-lang-auth/angular` and `awesome_flutter_auth`; the README does too, in its
  compatibility list, section headings and Angular import (#15).
- Package metadata now has project URLs (1.1.0 had none): Homepage, Documentation,
  Repository, Issues and Changelog. Repository and Issues point to the
  `awesome-lang-auth` GitHub organization (#11).
- Admin `POST /api/users/{user_id}/roles` now passes an optional `tenantId` from the
  request body to `RolesPermissionsStore.add_role_to_user(..., tenant_id=...)`; it was
  ignored before (#13).
- The admin panel page is rendered by the server and is never answered with `401`/`403`:
  without a session that passes the access policy it is served with the sign-in form
  (#21).
- Panel tabs are shown only when every endpoint they call exists in this router:
  Sessions, Roles & Permissions, Tenants and linked accounts, each with its store. The
  Control, API Keys, Webhooks, metadata, 2FA-policy, templates and upload tabs stay
  hidden; their REST endpoints, where present, are unchanged (#21).

### Fixed

- The auth router's own `GET <api_prefix>/ui/config` no longer hides the built-in UI's
  node-shaped one: with the UI mounted at `<api_prefix>/ui`, the endpoint returned the
  raw `ui_config` (`{}`) whenever the router had been included first (#18).
- The built-in UI mounted at `<api_prefix>/ui` inside a sub-application reported
  `apiPrefix` without the sub-application's path (`/auth` instead of `/api/auth`), in
  `/config` and in the pages, so `auth.js` called routes that did not exist (#18).
- The bundled `auth.js` had lost its first line (`/**`), so browsers rejected it with a
  syntax error and `window.AwesomeNodeAuth` was never defined (#17). It is again the
  awesome-node-auth runtime byte for byte (the file shipped in `@awesome-lang-auth/node`
  1.10.8); a test pins its sha256, checks the served bytes, and runs `node --check` on
  them when Node.js is available.
- `POST /change-email/confirm` in cookie mode no longer fails with a server error when it
  re-issues the auth cookies (#13).
- Test-only: the router tests pass with pytest-asyncio 1.4.0 (#12).
- The admin panel was unusable (#20, #21): `admin.js` and `admin.css` were referenced by
  the page but never served (now `GET <admin_prefix>/assets/admin.js` and
  `/assets/admin.css`, with absolute URLs in the page); the configuration injected as
  `window.__ADMIN_CONFIG__` did not carry the keys `admin.js` reads; and the sign-in
  endpoints the panel posts to did not exist.
- A fresh install failed on every request with `TypeError: get_logger() takes 1
  positional argument...`: recent FastAPI releases call `opentelemetry-api` with the
  pre-1.46 signature. `opentelemetry-api` is capped below 1.46 until FastAPI supports it
  (#21).

### Known issues

- Still open from #20: the panel has no way to create a user.
- In the panel, a successful delete is reported as an error (the `DELETE` endpoints
  answer `204` with no body, which `admin.js` does not expect), API error messages are
  not shown (`detail` instead of `error`), and tenant members are not listed.
- When the panel is mounted under a prefix protected by `CsrfMiddleware`, sign-out and
  the panel's changes are rejected with `403`: `admin.js` does not send `X-CSRF-Token`.

---

## [1.1.0] - 2026-05-06

### Added

#### AuthEventBus (mirrors awesome-node-auth)
- `AuthEventBus` — lightweight publish/subscribe bus for identity events.  Both sync and
  async handlers supported; wildcard topic `'*'` receives every event.
- `AuthEventNames` — standard event name constants following the `domain.resource.action`
  convention (`identity.auth.login.success`, `identity.user.created`, etc.).
- `AuthEventPayload` — type alias for the event dict published on the bus.
- `AuthTools` now accepts `event_bus: AuthEventBus` — `track()` automatically publishes
  every event onto the bus so external listeners (audit logs, analytics, etc.) can react
  without coupling to the auth flow.

#### Multi-channel `notify()` (mirrors awesome-node-auth >= 1.8.0)
- `AuthTools.notify()` now supports `channels` parameter: `'sse'` (default), `'email'`,
  and `'sms'`.
- `NotificationService` — thin facade wrapping `MailerService` and `SmsService` for
  transport-agnostic notifications.
- `SmsService` — HTTP GET SMS gateway client (mirrors `SmsService` from awesome-node-auth).
- `SmsConfig` — configuration dataclass for the SMS transport.
- `SendEmailOptions` / `SendSmsOptions` — options dataclasses for `NotificationService`.
- `AuthTools` now accepts `email_config: MailerConfig`, `sms_config: SmsConfig`, and
  `user_store: UserStore` to enable email and SMS notification channels.

#### Identity Provider (IdP) mode (mirrors awesome-node-auth)
- `IdProviderConfig` — dataclass that activates RS256/RSA-2048 IdP mode.  When set on
  `AuthConfig.id_provider`, the auth router signs JWTs with RS256 and exposes a public
  JWKS endpoint (`GET {api_prefix}/.well-known/jwks.json`).
- Auto-generation of an ephemeral RSA keypair for development (with a startup warning).
- `ResourceServerConfig` — dataclass that activates Resource Server mode.  When set on
  `AuthConfig.resource_server`, auth dependencies validate tokens against a remote JWKS
  URL instead of the local HS256 secret.
- `JwksService` — utility class for RSA keypair generation, PEM ↔ JWK conversion, and
  JWKS document building.
- `JwksClient` — async cached HTTP client for fetching remote JWKS endpoints (used by
  Resource Server mode).
- `JWK` — JWK data object.
- `jwt_utils`: new helpers `create_idp_access_token()`, `create_idp_refresh_token()`, and
  `decode_token_with_jwks()` for RS256 token creation and JWKS-based verification.
- `get_current_user`, `require_auth`, `require_roles` now automatically switch to
  JWKS-based RS256 verification when Resource Server mode is active.

---

## [1.0.0] - 2026-05-05

### Added

- Initial release of `awesome-python-auth`.
- FastAPI authentication library fully compatible with [ng-awesome-node-auth](https://github.com/nik2208/ng-awesome-node-auth) (Angular) and [awesome-node-auth-flutter](https://github.com/nik2208/awesome-node-auth-flutter) (Flutter).
- Cookie-based auth (HttpOnly `access-token` + `refresh-token`) for Angular/web clients.
- Bearer token auth (`X-Auth-Strategy: bearer`) for Flutter native clients.
- CSRF protection via `CsrfMiddleware`.
- TOTP two-factor authentication.
- Magic-link and SMS/OTP login flows.
- Password reset, email verification, and email change flows.
- Session management (list & revoke sessions).
- Account linking for OAuth providers.
- RBAC support via `RolesPermissionsStore`.
- Multi-tenancy support via `TenantStore`.
- Token store with TTL (`TokenStore`).
- Linked accounts store (`LinkedAccountsStore`, `PendingLinkStore`).
- Admin router (`build_admin_router`).
- UI router (`build_ui_router`) serving bundled HTML/CSS/JS assets.
- Tools router (`build_tools_router`) with Server-Sent Events (`SseManager`).
- API key support (`ApiKeyService`).
- Webhook sender (`WebhookSender`).
- In-memory store implementations for all extension points.
- GitHub Actions CI (Python 3.11 & 3.12) and PyPI publish via OIDC Trusted Publishing.
