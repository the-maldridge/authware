package authware

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/meehow/securebytes"
)

// NewAuth returns a basic auth middleware.
func NewAuth() (*BasicMiddleware, error) {
	x := new(BasicMiddleware)

	authsList := []string{}
	for _, mech := range strings.Split(os.Getenv("AUTHWARE_BASIC_MECHS"), ":") {
		if mech != "" {
			authsList = append(authsList, mech)
		}
	}
	if len(authsList) == 0 {
		authsList = []string{"htpasswd"}
		slog.Warn("No auth mechanisms specified, defaulting to built in list", "list", authsList)
	}
	for _, mech := range authsList {
		a, err := Initialize(mech)
		if err != nil {
			slog.Error("Could not initialize auth", "mechanism", mech, "error", err)
			return nil, err
		}
		x.a = append(x.a, a)
	}

	tokenList := []string{}
	for _, mech := range strings.Split(os.Getenv("AUTHWARE_TOKEN_MECHS"), ":") {
		if mech != "" {
			tokenList = append(tokenList, mech)
		}
	}
	for _, mech := range tokenList {
		ta, err := InitializeToken(mech)
		if err != nil {
			slog.Error("Could not initialize token auth", "mechanism", mech, "error", err)
			return nil, err
		}
		x.ta = append(x.ta, ta)
	}

	key := os.Getenv("AUTHWARE_SESSION_KEY")
	if key == "" {
		key = rand.Text()
		slog.Warn("AUTHWARE_SESSION_KEY not set; using a random per-process key. Sessions will not survive restarts.")
	}

	x.sb = securebytes.New(
		[]byte(key),
		securebytes.JSONSerializer{},
	)

	sg := os.Getenv("AUTHWARE_STRICT_GROUPS")
	if sg != "" {
		strict, err := strconv.ParseBool(sg)
		if err != nil {
			slog.Warn("Invalid AUTHWARE_STRICT_GROUPS value, defaulting to false", "value", sg, "error", err)
		} else {
			x.strictGroups = strict
		}
	}

	return x, nil
}

// BasicHandler implements the HTTP handler interface.
func (b *BasicMiddleware) BasicHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok {
			slog.Debug("Received request with no auth", "url", r.URL.String())
			w.Header().Set("WWW-Authenticate", `Basic realm="restricted", charset="UTF-8"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "HTTP Basic Authentication Required")
			return
		}

		user, err := b.authByUsernamePassword(r.Context(), u, p)
		if err != nil {
			slog.Debug("Denying request after no auth method matched")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, "Access Denied")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
	})
}

func (b *BasicMiddleware) authByUsernamePassword(ctx context.Context, user, pass string) (User, error) {
	for _, a := range b.a {
		slog.Debug("Attempting authentication", "mech", a.Name())
		if a.AuthUserPassword(ctx, user, pass) == nil {
			groups, err := a.UserGroups(ctx, user)
			if err != nil {
				if b.strictGroups {
					slog.Warn("Error while retrieving user groups, denying request", "mech", a.Name(), "error", err)
					return User{}, err
				}
				slog.Warn("Error while retrieving user groups", "mech", a.Name(), "error", err)
				groups = make(map[string]struct{})
			}

			usr := User{
				AuthedBy: a.Name(),
				Identity: user,
				Groups:   groups,
			}
			return usr, nil
		}
	}
	return User{}, ErrUnauthenticated{}
}

// bearerToken extracts the token from an "Authorization: Bearer
// <token>" header, returning false if the header is absent or does
// not use the Bearer scheme.
func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return strings.TrimSpace(h[len(p):]), true
	}
	return "", false
}

// authenticateToken walks the token authenticator chain in order,
// first match wins.
func (b *BasicMiddleware) authenticateToken(ctx context.Context, token string) (User, error) {
	for _, ta := range b.ta {
		slog.Debug("Attempting token authentication", "mech", ta.Name())
		if u, err := ta.AuthToken(ctx, token); err == nil {
			u.AuthedBy = ta.Name()
			return u, nil
		}
	}
	return User{}, ErrUnauthenticated{}
}
