# AGENTS.md

authware is a Go library providing HTTP auth middlewares (basic auth,
login-form/cookie sessions, multi-scheme) with pluggable backends
(htpasswd, LDAP, PAM, NetAuth). It is a library, not an application;
the only runnable code is the demo.

## Modules

This repo contains **two separate Go modules**:

- Root (`github.com/the-maldridge/authware`) — the library.
- `demo/basic/` — its own module with `replace github.com/the-maldridge/authware => ../../`.

Run build/vet/test commands from the correct directory. There is no
Makefile, CI, or test suite anywhere in the repo.

```sh
go build ./...          # from repo root (library)
go vet ./...            # from repo root
cd demo/basic && go run .   # run the demo on :8000 (user/password)
```

## Architecture

- `authware.go` — global factory registry. `RegisterFactory(name, f)`
  stores a `Factory` (a `func() (Authenticator, error)`) in a package
  map; `Initialize(name)` looks one up and calls it.
- `type.go` — core interfaces: `Authenticator`
  (`AuthUserPassword`, `UserGroups`, `Name`), `Factory`, `Middleware`,
  `User`, `UserKey`, `Session`.
- `basic.go` — `NewAuth()` builds a `BasicMiddleware` from the
  configured mechanism list; `BasicHandler` is the HTTP basic auth
  middleware; `authByUsernamePassword` walks the authenticator chain
  in order, first match wins.
- `login.go` — cookie-session handlers: `LoginHandler` (redirects to
  login path when unauthenticated), `SessionHandler` (same validation
  but passes through without redirect), `LoginFormHandler` (validates
  form, sets encrypted session cookie), `LogoutHandler`.
- `multi.go` — `MultiAuthHandler` picks basic auth if the request has
  a `Authorization` header, else the cookie handler.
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
`authware.Authenticator`.

### Configuration is environment variables only

All config is read from `AUTHWARE_*` env vars, no config files or
constructor arguments:

- `AUTHWARE_BASIC_MECHS` — colon-separated mechanism list for
  `NewAuth()` (default `htpasswd`).
- `AUTHWARE_SESSION_KEY` — see gotcha below.
- `AUTHWARE_SESSION_LIFETIME` — Go duration, default `1h`.
- `AUTHWARE_HTPASSWD_FILE` / `AUTHWARE_HTGROUP_FILE` — default
  `.htpasswd` / `.htgroup`.
- `AUTHWARE_LDAP_URL`, `AUTHWARE_LDAP_BASEDN`, `AUTHWARE_LDAP_GROUPATTR`
  (usually `memberOf`), `AUTHWARE_LDAP_BIND_TEMPLATE` (string with `%s`).
- `AUTHWARE_PAM_SERVICE` — default `passwd`.
- NetAuth uses the system NetAuth config file (viper: `/etc/netauth/`,
  `$HOME/.netauth`, `.`), not env vars.

## Gotchas

- **`NewAuth()` double-looks-up the session key** (`basic.go:34-42`):
  it reads `AUTHWARE_SESSION_KEY`, then passes that *value* to
  `os.Getenv` again. If the var is unset it generates a random key
  name and looks that up (always empty). So setting
  `AUTHWARE_SESSION_KEY` to a literal key does not do what you'd
  expect; the value must itself be the name of another env var.
  Treat this as existing behavior, not something to "fix" casually.
- **`MultiAuthHandler` depends on `LoginHandler` having been called
  first**: `LoginHandler` stores its result in `b.cookieHandler`, and
  `MultiAuthHandler` calls `b.cookieHandler(next)` directly. If
  `LoginHandler` was never invoked on that middleware instance,
  `cookieHandler` is nil and the cookie path panics.
- **PAM is behind a build tag**: `backend/pam/pam.go` has
  `//go:build pam`; `disabled.go` has `//go:build !pam` and compiles
  to a no-op. Building with `-tags pam` requires PAM headers
  (`pam-devel`/`pam-dev`). The default build never links PAM.
- **htpasswd backend spawns a SIGHUP-reload goroutine per `New()`
  call** (`backend/htpasswd/htpasswd.go:56-70`). Multiple
  initializations register multiple signal listeners.
- **LDAP backend dials a fresh connection per request** (no pooling)
  and requires anonymous bind for the group search.
- **`UserGroups` errors are swallowed by the middleware**
  (`basic.go:74-78`): a user still authenticates with an empty group
  set if group lookup fails.
- **`User.Identity` is the user-supplied string**, not necessarily
  what was sent to the backend (e.g. LDAP bind template expansion).
- **Consumers retrieve the user via type assertion**:
  `r.Context().Value(authware.UserKey{}).(authware.User)` — the
  assertion will panic if the request wasn't authenticated by an
  authware middleware.
- **The `.htgroup` file must exist** (may be empty) or htpasswd
  `New()` fails.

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
  `MultiAuthHandler` on chi routes. Update it when adding features.
