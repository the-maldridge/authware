package authware

import (
	"context"
	"sync"
	"testing"
	"time"
)

var fakeAuthOnce sync.Once

// registerFakeAuth registers a test authenticator under the name
// "test-fake".
func registerFakeAuth() {
	fakeAuthOnce.Do(func() {
		RegisterFactory("test-fake", func() (Authenticator, error) {
			return fakeAuth{}, nil
		})
	})
}

type fakeAuth struct{}

func (fakeAuth) AuthUserPassword(ctx context.Context, user, pass string) error {
	if user == "user" && pass == "pass" {
		return nil
	}
	return new(ErrUnauthenticated)
}

func (fakeAuth) UserGroups(ctx context.Context, user string) (map[string]struct{}, error) {
	return map[string]struct{}{"admins": {}}, nil
}

func (fakeAuth) Name() string { return "test-fake" }

func TestUserFromContext(t *testing.T) {
	if _, ok := UserFromContext(context.Background()); ok {
		t.Fatal("expected no user in bare context")
	}
	u := User{Identity: "user", AuthedBy: "test-fake"}
	ctx := context.WithValue(context.Background(), UserKey{}, u)
	got, ok := UserFromContext(ctx)
	if !ok || got.Identity != "user" {
		t.Fatalf("expected user in context, got %v ok=%v", got, ok)
	}
}

func TestSessionKeySharedAcrossInstances(t *testing.T) {
	t.Setenv("AUTHWARE_SESSION_KEY", "a shared key for testing")
	t.Setenv("AUTHWARE_BASIC_MECHS", "test-fake")
	registerFakeAuth()

	m1, err := NewAuth()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := NewAuth()
	if err != nil {
		t.Fatal(err)
	}

	session := Session{Expires: time.Now().Add(time.Hour), User: User{Identity: "user"}}
	b64, err := m1.sb.EncryptToBase64(session)
	if err != nil {
		t.Fatal(err)
	}

	var out Session
	if err := m2.sb.DecryptBase64(b64, &out); err != nil {
		t.Fatalf("cookie encrypted by one instance could not be decrypted by another: %v", err)
	}
	if out.User.Identity != "user" {
		t.Fatalf("unexpected user %q", out.User.Identity)
	}
}
