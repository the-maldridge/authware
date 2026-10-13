package authware

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
)

// MultiAuthHandler tries to find a valid scheme and then perform auth
// using a given middleware.
func (b *BasicMiddleware) MultiAuthHandler() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, _, ok := r.BasicAuth(); ok {
				b.BasicHandler(next).ServeHTTP(w, r)
				return
			}
			if token, ok := bearerToken(r); ok && len(b.ta) > 0 {
				user, err := b.authenticateToken(r.Context(), token)
				if err != nil {
					w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
				return
			}
			if user, ok := b.sessionFromRequest(r); ok {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		})
	}
}

// OptionalAuthHandler authenticates a request on a best-effort basis.
// If the request carries valid basic auth credentials or a valid
// session cookie, the user is placed in the request context. If the
// request carries no credentials, it is passed through as anonymous
// with no user in the context. If the request carries basic auth
// credentials that fail to validate, the request is rejected with a
// 401. This lets a single middleware sit in front of a group of routes
// where some are public and some require authentication, with the
// per-route decision made by the handler via UserFromContext.
func (b *BasicMiddleware) OptionalAuthHandler() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, _, ok := r.BasicAuth(); ok {
				b.BasicHandler(next).ServeHTTP(w, r)
				return
			}
			if token, ok := bearerToken(r); ok && len(b.ta) > 0 {
				user, err := b.authenticateToken(r.Context(), token)
				if err != nil {
					w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
				return
			}
			if user, ok := b.sessionFromRequest(r); ok {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// TokenAuthHandler implements HTTP bearer token authentication.  The
// token is taken from the Authorization header and resolved to a user
// by the configured token authenticators.
func (b *BasicMiddleware) TokenAuthHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			slog.Debug("Received request with no token", "url", r.URL.String())
			w.Header().Set("WWW-Authenticate", `Bearer`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "HTTP Bearer Token Authentication Required")
			return
		}

		user, err := b.authenticateToken(r.Context(), token)
		if err != nil {
			slog.Debug("Denying request after no token method matched")
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, "Access Denied")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
	})
}
