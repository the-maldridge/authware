# Basic Demo

This demo will spin up a trivial web server so that you can see how
the auth middlewares work.  On startup, try loading
http://localhost:8000/ to see the landing page, followed by the
authenticated prefixes below.

The demo ships with the following credentials:

  * username: `user`
    password: `password`

  * bearer token: `demo-token` (stored as a SHA-256 digest in
    `.apitokens`)

By default the demo has the `htpasswd` backend enabled, but you should
be able to enable any backend that is supported for basic auth. The
bearer token endpoints require `AUTHWARE_TOKEN_MECHS=apitoken` to be
set in the environment.

Launch the demo by running:

```
$ AUTHWARE_TOKEN_MECHS=apitoken go run .
```

Routes:

  * `/basic/` — HTTP basic auth
  * `/login` + `/logged-in/` — login form with cookie sessions
  * `/multi/` — basic auth, bearer token, or session cookie
  * `/optional/` — best-effort auth, anonymous allowed
  * `/token/` — bearer token auth only
