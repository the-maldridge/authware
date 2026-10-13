package authware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

var fakeTokenAuthOnce sync.Once

// registerFakeTokenAuth registers a test token authenticator under
// the name "test-token-fake".
func registerFakeTokenAuth() {
	fakeTokenAuthOnce.Do(func() {
		RegisterTokenFactory("test-token-fake", func() (TokenAuthenticator, error) {
			return fakeTokenAuth{}, nil
		})
	})
}

type fakeTokenAuth struct{}

func (fakeTokenAuth) AuthToken(ctx context.Context, token string) (User, error) {
	if token == "good-token" {
		return User{Identity: "tokenuser", Groups: map[string]struct{}{"tokengroup": {}}}, nil
	}
	return User{}, new(ErrUnauthenticated)
}

func (fakeTokenAuth) Name() string { return "test-token-fake" }

func newTestMiddleware(t *testing.T) *BasicMiddleware {
	t.Helper()
	t.Setenv("AUTHWARE_SESSION_KEY", "a shared key for testing")
	t.Setenv("AUTHWARE_BASIC_MECHS", "test-fake")
	registerFakeAuth()

	m, err := NewAuth()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// newTestMiddlewareWithToken is like newTestMiddleware but also
// configures the fake token mechanism.
func newTestMiddlewareWithToken(t *testing.T) *BasicMiddleware {
	t.Helper()
	t.Setenv("AUTHWARE_SESSION_KEY", "a shared key for testing")
	t.Setenv("AUTHWARE_BASIC_MECHS", "test-fake")
	t.Setenv("AUTHWARE_TOKEN_MECHS", "test-token-fake")
	registerFakeAuth()
	registerFakeTokenAuth()

	m, err := NewAuth()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sessionCookie(t *testing.T, m *BasicMiddleware) *http.Cookie {
	t.Helper()
	b64, err := m.sb.EncryptToBase64(Session{
		Expires: time.Now().Add(time.Hour),
		User:    User{Identity: "user", AuthedBy: "test-fake"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "session", Value: b64}
}

func TestMultiAuthHandlerWithoutLoginHandler(t *testing.T) {
	m := newTestMiddleware(t)

	// MultiAuthHandler must not panic even though LoginHandler was
	// never called on this instance.
	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Error("expected user in context")
		}
		if u.Identity != "user" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.AddCookie(sessionCookie(t, m))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMultiAuthHandlerNoCredentials(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called without credentials")
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMultiAuthHandlerInvalidCookie(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called with an invalid cookie")
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "not-a-valid-cookie"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerAnonymous(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			t.Error("expected no user in context for anonymous request")
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerInvalidCookieIsAnonymous(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			t.Error("expected no user in context for invalid cookie")
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "not-a-valid-cookie"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerSession(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "user" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.AddCookie(sessionCookie(t, m))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerBasicAuth(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "user" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.SetBasicAuth("user", "pass")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerBadBasicAuth(t *testing.T) {
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called with failing basic auth")
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.SetBasicAuth("user", "wrong")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestTokenAuthHandlerValidToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.TokenAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "tokenuser" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
		if u.AuthedBy != "test-token-fake" {
			t.Errorf("unexpected authed-by %q", u.AuthedBy)
		}
		if _, ok := u.Groups["tokengroup"]; !ok {
			t.Error("expected tokengroup in groups")
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/token/", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestTokenAuthHandlerInvalidToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.TokenAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called with an invalid token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/token/", nil)
	req.Header.Set("Authorization", "Bearer bad-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Errorf("unexpected WWW-Authenticate %q", rec.Header().Get("WWW-Authenticate"))
	}
}

func TestTokenAuthHandlerNoToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.TokenAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called without a token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/token/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("unexpected WWW-Authenticate %q", rec.Header().Get("WWW-Authenticate"))
	}
}

func TestMultiAuthHandlerBearerToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "tokenuser" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMultiAuthHandlerInvalidBearerToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called with an invalid token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.Header.Set("Authorization", "Bearer bad-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMultiAuthHandlerBearerIgnoredWithoutTokenMechs(t *testing.T) {
	// No token mechs configured: a Bearer header must be ignored and
	// the request must fall through to the session cookie.
	m := newTestMiddleware(t)

	handler := m.MultiAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "user" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/multi/", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	req.AddCookie(sessionCookie(t, m))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerBearerToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok {
			t.Fatal("expected user in context")
		}
		if u.Identity != "tokenuser" {
			t.Errorf("unexpected identity %q", u.Identity)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/optional/", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerInvalidBearerToken(t *testing.T) {
	m := newTestMiddlewareWithToken(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not be called with an invalid token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/optional/", nil)
	req.Header.Set("Authorization", "Bearer bad-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestOptionalAuthHandlerBearerIgnoredWithoutTokenMechs(t *testing.T) {
	// No token mechs configured: a Bearer header must be ignored and
	// the request must pass through as anonymous.
	m := newTestMiddleware(t)

	handler := m.OptionalAuthHandler()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			t.Error("expected no user in context")
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/optional/", nil)
	req.Header.Set("Authorization", "Bearer good-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}
