package authware

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// sessionFromRequest validates the session cookie on r and returns
// the stored user, or false if the cookie is missing, invalid, or
// expired.
func (b *BasicMiddleware) sessionFromRequest(r *http.Request) (User, bool) {
	cookie, err := r.Cookie("session")
	if err != nil {
		return User{}, false
	}
	var session Session
	if err := b.sb.DecryptBase64(cookie.Value, &session); err != nil {
		return User{}, false
	}
	if time.Now().After(session.Expires) {
		// Session Expired
		return User{}, false
	}
	return session.User, true
}

// LoginHandler sets up a middleware that handles input from a login
// form and sets a cookie.
func (b *BasicMiddleware) LoginHandler(loginPath string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := b.sessionFromRequest(r)
			if !ok {
				loginURL := url.URL{Path: loginPath}
				nextPath := r.URL.EscapedPath()
				q := loginURL.Query()
				q.Add("next", nextPath)
				loginURL.RawQuery = q.Encode()
				http.Redirect(w, r, loginURL.String(), http.StatusSeeOther)
				return
			}

			// Serve the rest of the chain with the user in the
			// request context.
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
		})
	}
}

// SessionHandler does the same verification that the LoginHandler
// does, but without the redirect.
func (b *BasicMiddleware) SessionHandler() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := b.sessionFromRequest(r)
			if !ok {
				next.ServeHTTP(w, r)
				return
			}

			// Serve the rest of the chain with the user in the
			// request context.
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
		})
	}
}

// LogoutHandler clears the cookie and sends the caller somewhere
// else.
func (b *BasicMiddleware) LogoutHandler(nextPath string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &http.Cookie{
			Name:    "session",
			Path:    "/",
			Expires: time.Now().Add(time.Minute * -1),
		}
		http.SetCookie(w, c)
		http.Redirect(w, r, nextPath, http.StatusSeeOther)
	}
}

// LoginFormHandler responds to the form submit and cookies the
// request.
func (b *BasicMiddleware) LoginFormHandler(userField, passField, defaultNext string) func(http.ResponseWriter, *http.Request) {
	duration := os.Getenv("AUTHWARE_SESSION_LIFETIME")
	if duration == "" {
		duration = "1h"
	}
	sessionLifetime, err := time.ParseDuration(duration)
	if err != nil {
		slog.Warn("Invalid AUTHWARE_SESSION_LIFETIME value, defaulting to 1h", "value", duration, "error", err)
		sessionLifetime = time.Hour
	}

	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "Form must contain %s and %s as fields\n", userField, passField)
			return
		}

		user, err := b.authByUsernamePassword(r.Context(), r.FormValue(userField), r.FormValue(passField))
		if err != nil {
			slog.Debug("Denying request after no auth method matched")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, "Access Denied")
			return
		}

		session := Session{
			Expires: time.Now().Add(sessionLifetime),
			User:    user,
		}
		b64, err := b.sb.EncryptToBase64(session)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			slog.Error("Error creating cookie", "error", err)
			return
		}
		cookie := &http.Cookie{
			Name:     "session",
			Value:    b64,
			Path:     "/",
			HttpOnly: true,
			Expires:  time.Now().Add(sessionLifetime + time.Minute),
		}
		http.SetCookie(w, cookie)
		next := r.URL.Query().Get("next")
		if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
			slog.Debug("Default value for next used on login", "next", next)
			next = defaultNext
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
}
