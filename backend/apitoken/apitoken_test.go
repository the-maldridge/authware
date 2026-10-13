package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func digest(t *testing.T, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func writeTokenFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".apitokens")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewResolvesToken(t *testing.T) {
	path := writeTokenFile(t, "# comment\n\n"+digest(t, "secret")+" alice admins,devs\n")
	t.Setenv("AUTHWARE_APITOKEN_FILE", path)

	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() != "apitoken" {
		t.Fatalf("unexpected name %q", b.Name())
	}

	u, err := b.AuthToken(context.Background(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	if u.Identity != "alice" {
		t.Fatalf("unexpected identity %q", u.Identity)
	}
	if _, ok := u.Groups["admins"]; !ok {
		t.Error("expected admins group")
	}
	if _, ok := u.Groups["devs"]; !ok {
		t.Error("expected devs group")
	}
}

func TestNewUnknownToken(t *testing.T) {
	path := writeTokenFile(t, digest(t, "secret")+" alice\n")
	t.Setenv("AUTHWARE_APITOKEN_FILE", path)

	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AuthToken(context.Background(), "wrong"); err == nil {
		t.Fatal("expected error for unknown token")
	}
}

func TestNewNoGroups(t *testing.T) {
	path := writeTokenFile(t, digest(t, "secret")+" bob\n")
	t.Setenv("AUTHWARE_APITOKEN_FILE", path)

	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	u, err := b.AuthToken(context.Background(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	if u.Identity != "bob" {
		t.Fatalf("unexpected identity %q", u.Identity)
	}
	if len(u.Groups) != 0 {
		t.Fatalf("expected no groups, got %v", u.Groups)
	}
}

func TestNewMalformedLine(t *testing.T) {
	cases := map[string]string{
		"too few fields":  "deadbeef alice",
		"too many fields": digest(t, "x") + " alice a b c",
		"bad digest":      "nothex alice",
		"short digest":    "abcdef alice",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeTokenFile(t, content+"\n")
			t.Setenv("AUTHWARE_APITOKEN_FILE", path)
			if _, err := New(); err == nil {
				t.Fatal("expected error for malformed line")
			}
		})
	}
}

func TestNewMissingFile(t *testing.T) {
	t.Setenv("AUTHWARE_APITOKEN_FILE", filepath.Join(t.TempDir(), "does-not-exist"))
	if _, err := New(); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestNewWithLookup(t *testing.T) {
	b := NewWithLookup(func(ctx context.Context, token string) (string, map[string]struct{}, error) {
		if token == "pluggable" {
			return "carol", map[string]struct{}{"ops": {}}, nil
		}
		return "", nil, context.Canceled
	})

	u, err := b.AuthToken(context.Background(), "pluggable")
	if err != nil {
		t.Fatal(err)
	}
	if u.Identity != "carol" {
		t.Fatalf("unexpected identity %q", u.Identity)
	}
	if _, ok := u.Groups["ops"]; !ok {
		t.Error("expected ops group")
	}

	if _, err := b.AuthToken(context.Background(), "nope"); err == nil {
		t.Fatal("expected error from lookup")
	}
}
