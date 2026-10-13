# authware - Its middleware, for auth

This is a collection of basic middlewares that allow you to
authenticate users on a webserver.  It is architected in such a way
that the authenticators are not exclusively locked to HTTP use cases,
and it is possible to get access to the authenticators directly.  You
can also write your own if you want a backend that this library does
not support.

For information on how to use this library, consult the [basic
demo](./demo/basic/).

## Configuration

All configuration is read from environment variables:

- `AUTHWARE_BASIC_MECHS` — colon-separated list of authentication
  mechanisms to try in order (default `htpasswd`).
- `AUTHWARE_SESSION_KEY` — the session cookie encryption key. If
  unset, a random per-process key is generated and sessions will not
  survive restarts.
- `AUTHWARE_SESSION_LIFETIME` — Go duration for session cookies
  (default `1h`).
- `AUTHWARE_STRICT_GROUPS` — bool (default `false`). When true, a
  group lookup failure denies the request instead of authenticating
  the user with an empty group set.
- `AUTHWARE_HTPASSWD_FILE` / `AUTHWARE_HTGROUP_FILE` — file paths for
  the htpasswd backend (default `.htpasswd` / `.htgroup`). The
  htgroup file must exist, but may be empty.
- `AUTHWARE_LDAP_URL`, `AUTHWARE_LDAP_BASEDN`,
  `AUTHWARE_LDAP_GROUPATTR`, `AUTHWARE_LDAP_BIND_TEMPLATE` —
  configuration for the LDAP backend. The bind template is a string
  with `%s` replaced by the username.
- `AUTHWARE_PAM_SERVICE` — PAM service name (default `passwd`). The
  PAM backend must be enabled with `-tags pam`.

The NetAuth backend reads the system NetAuth configuration file
instead of environment variables.
