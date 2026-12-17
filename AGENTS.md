# AGENTS.md

authware is a Go library providing HTTP auth middlewares (basic auth,
login-form/cookie sessions, bearer tokens, multi-scheme) with pluggable
backends (htpasswd, LDAP, PAM, NetAuth, apitoken). It is a library, not
an application; the only runnable code is the demo.

## Modules

This repo contains **two separate Go modules**:

- Root (`github.com/the-maldridge/authware`) — the library.
- `demo/basic/` — its own module with `replace github.com/the-maldridge/authware => ../../`.

Run build/vet/test commands from the correct directory. There is no
Makefile or CI; the test suite lives in the root module.

```sh
go build ./...          # from repo root (library)
go vet ./...            # from repo root
go test ./...           # from repo root
cd demo/basic && go run .   # run the demo on :8000 (user/password)
```

## Architecture

- `authware.go` — global factory registries. `RegisterFactory(name, f)`
  stores a `Factory` (a `func() (Authenticator, error)`) in a package
  map; `Initialize(name)` looks one up and calls it. The token
  equivalents `RegisterTokenFactory` / `InitializeToken` do the same
  for `TokenFactory` / `TokenAuthenticator`.
- `type.go` — core interfaces: `Authenticator`
  (`AuthUserPassword`, `UserGroups`, `Name`), `TokenAuthenticator`
  (`AuthToken`, `Name`), `Factory`, `TokenFactory`, `Middleware`,
  `User`, `UserKey`, `Session`, and the `UserFromContext` helper. It
  also holds the optional `UserLister` and `GroupLister` interfaces
  with their `ListQuery`; `internal/listing` applies the query.
  The two credential models are parallel: `Authenticator` validates a
  client-asserted identity (user + password), while
  `TokenAuthenticator` resolves an identity from a bearer token alone.
- `basic.go` — `NewAuth()` builds a `BasicMiddleware` from the
  configured mechanism lists (`AUTHWARE_BASIC_MECHS` and
  `AUTHWARE_TOKEN_MECHS`); `BasicHandler` is the HTTP basic auth
  middleware; `authByUsernamePassword` walks the authenticator chain
  in order, first match wins; `bearerToken` extracts the token from
  the `Authorization` header; `authenticateToken` walks the token
  chain the same way.
- `login.go` — cookie-session handlers: `LoginHandler` (redirects to
  login path when unauthenticated), `SessionHandler` (same validation
  but passes through without redirect), `LoginFormHandler` (validates
  form, sets encrypted session cookie), `LogoutHandler`. Both handlers
  share the `sessionFromRequest` validator.
- `multi.go` — `MultiAuthHandler` picks basic auth if the request has
  a `Authorization` header, else a bearer token (only when token
  mechanisms are configured), else the cookie handler, else `401`.
  `OptionalAuthHandler` does the same best-effort lookup but passes
  through as anonymous (no user in context) when no credentials are
  present; it only returns `401` when explicit basic auth credentials
  or a bearer token fail validation. `TokenAuthHandler` is a
  dedicated bearer-token middleware: no token or a failing token
  yields `401` with a `WWW-Authenticate: Bearer` header.
- `errors.go` — sentinel error structs (`ErrDoesNotExist`,
  `ErrUnauthenticated`, `ErrBackendInternal`), returned as pointers
  via `new(authware.ErrUnauthenticated)`.
- `backend/<name>/` — one package per backend.

### Backend registration is via `init()` + blank import

Each backend package calls `authware.RegisterFactory("<name>", New)`
in its `init()`. A consumer only gets a backend if it **blank-imports**
the package (see `demo/basic/main.go`). Forgetting the blank import
means `Initialize` returns `ErrDoesNotExist` at runtime, not a compile
error. When adding a new backend, follow this pattern exactly:
package named after the mechanism, `init()` registering the factory,
`New()` reading config, unexported struct implementing
`authware.Authenticator`. Token backends do the same with
`RegisterTokenFactory` and `authware.TokenAuthenticator` (see
`backend/apitoken/`).

### Configuration is environment variables only

All config is read from `AUTHWARE_*` env vars, no config files or
constructor arguments:

- `AUTHWARE_BASIC_MECHS` — colon-separated mechanism list for
  `NewAuth()` (default `htpasswd`).
- `AUTHWARE_TOKEN_MECHS` — colon-separated token mechanism list for
  `NewAuth()` (default empty; token auth is opt-in). When set,
  `MultiAuthHandler` / `OptionalAuthHandler` accept bearer tokens and
  `TokenAuthHandler` becomes usable.
- `AUTHWARE_SESSION_KEY` — the session encryption key itself.
  If unset, a random per-process key is generated and sessions will
  not survive restarts.
- `AUTHWARE_SESSION_LIFETIME` — Go duration, default `1h`.
- `AUTHWARE_STRICT_GROUPS` — bool, default `false`. When true, a
  `UserGroups` error denies the request instead of authenticating
  with an empty group set.
- `AUTHWARE_HTPASSWD_FILE` / `AUTHWARE_HTGROUP_FILE` — default
  `.htpasswd` / `.htgroup`.
- `AUTHWARE_LDAP_URL`, `AUTHWARE_LDAP_BASEDN`, `AUTHWARE_LDAP_GROUPATTR`
  (usually `memberOf`), `AUTHWARE_LDAP_BIND_TEMPLATE` (string with `%s`).
- `AUTHWARE_LDAP_USER_FILTER`, `AUTHWARE_LDAP_GROUP_FILTER` — optional,
  used only for listing.
- `AUTHWARE_PAM_SERVICE` — default `passwd`.
- `AUTHWARE_APITOKEN_FILE` — token file for the `apitoken` backend
  (default `.apitokens`). Format: one `<sha256-hex> <identity>
  [group1,group2,...]` per line; `#` comments and blank lines are
  skipped. Tokens are stored as SHA-256 digests.
- NetAuth uses the system NetAuth config file (viper: `/etc/netauth/`,
  `$HOME/.netauth`, `.`), not env vars.

## Gotchas

- **PAM is behind a build tag**: `backend/pam/pam.go` has
  `//go:build pam`; `disabled.go` has `//go:build !pam` and registers
  a factory that returns an error telling the operator to build with
  `-tags pam`. Building with the tag requires PAM headers
  (`pam-devel`/`pam-dev`). The default build never links PAM.
- **The LDAP backend dials a fresh connection per request** (no
  pooling) and requires anonymous bind for the group search, so the
  LDAP server must allow anonymous reads of the group attribute under
  the base DN.
- **`UserGroups` errors are swallowed by the middleware by default**
  (`basic.go`): a user still authenticates with an empty group set if
  group lookup fails. Set `AUTHWARE_STRICT_GROUPS=true` to deny the
  request instead.
- **`User.Identity` is the user-supplied string**, not necessarily
  what was sent to the backend (e.g. LDAP bind template expansion).
- **Consumers should retrieve the user via `UserFromContext`**
  (`type.go`), which returns a two-value result instead of panicking
  on a request that wasn't authenticated by an authware middleware.
  The raw `r.Context().Value(authware.UserKey{}).(authware.User)`
  assertion still works but will panic if the key is absent.
- **The `.htgroup` file must exist** (may be empty) or htpasswd
  `New()` fails with an error explaining that it may be empty.

## Conventions

- Logging is `log/slog` with structured key/value pairs throughout;
  debug-level for per-request noise, warn/error for config and
  operational problems.
- Errors are unexported-field struct types in `errors.go` with
  value-receiver `Error()` methods; backends return them as pointers.
- Commit messages follow `path: Description` (e.g.
  `backend/htpasswd: Enable reloading`, `multi: Remove unneeded
  return`).
- Doc comments on all exported symbols, written in full sentences.
- The demo (`demo/basic/main.go`) is the reference for correct
  wiring: blank imports for backends, `NewAuth()`, then
  `BasicHandler` / `LoginHandler` + `LoginFormHandler` /
  `MultiAuthHandler` / `OptionalAuthHandler` / `TokenAuthHandler` on
  chi routes. Update it when adding features.
