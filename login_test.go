package authware

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func loginRequest(t *testing.T, m *BasicMiddleware, next string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/login"
	if next != "" {
		target += "?next=" + url.QueryEscape(next)
	}
	form := url.Values{}
	form.Set("username", "user")
	form.Set("password", "pass")
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.PostForm = form
	rec := httptest.NewRecorder()
	m.LoginFormHandler("username", "password", "/default/")(rec, req)
	return rec
}

func TestLoginFormHandlerSetsCookie(t *testing.T) {
	m := newTestMiddleware(t)

	rec := loginRequest(t, m, "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/default/" {
		t.Fatalf("expected redirect to /default/, got %q", loc)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "session" {
		t.Fatal("expected a session cookie to be set")
	}
}

func TestLoginFormHandlerRejectsExternalNext(t *testing.T) {
	m := newTestMiddleware(t)

	for _, next := range []string{"https://evil.com", "//evil.com", "http://evil.com/path"} {
		rec := loginRequest(t, m, next)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("next=%q: expected 303, got %d", next, rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/default/" {
			t.Fatalf("next=%q: expected redirect to /default/, got %q", next, loc)
		}
	}
}

func TestLoginFormHandlerAllowsRelativeNext(t *testing.T) {
	m := newTestMiddleware(t)

	rec := loginRequest(t, m, "/somewhere/")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/somewhere/" {
		t.Fatalf("expected redirect to /somewhere/, got %q", loc)
	}
}

func TestLoginFormHandlerRejectsBadCredentials(t *testing.T) {
	m := newTestMiddleware(t)

	form := url.Values{}
	form.Set("username", "user")
	form.Set("password", "wrong")
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.PostForm = form
	rec := httptest.NewRecorder()
	m.LoginFormHandler("username", "password", "/default/")(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}
