package htpasswd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/the-maldridge/authware"
)

func TestListing(t *testing.T) {
	dir := t.TempDir()
	htpasswdFile = filepath.Join(dir, ".htpasswd")
	htgroupFile = filepath.Join(dir, ".htgroup")
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(htpasswdFile, "bob:secret\n\nalice:secret\n")
	write(htgroupFile, "staff: alice bob\nempty:\n# old: carol\n")

	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	users, _, err := a.(authware.UserLister).ListUsers(ctx, authware.ListQuery{})
	if err != nil || !slices.Equal(users, []string{"alice", "bob"}) {
		t.Errorf("users = %v, %v", users, err)
	}
	groups, _, err := a.(authware.GroupLister).ListGroups(ctx, authware.ListQuery{})
	if err != nil || !slices.Equal(groups, []string{"empty", "staff"}) {
		t.Errorf("groups = %v, %v", groups, err)
	}

	write(htpasswdFile, "carol:secret\n")
	if err := a.(*htpasswdBackend).loadNames(); err != nil {
		t.Fatal(err)
	}
	users, _, _ = a.(authware.UserLister).ListUsers(ctx, authware.ListQuery{})
	if !slices.Equal(users, []string{"carol"}) {
		t.Errorf("users after reload = %v", users)
	}
}
