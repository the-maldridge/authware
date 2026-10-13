package authware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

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
