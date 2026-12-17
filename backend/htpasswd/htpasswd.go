package htpasswd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/tg123/go-htpasswd"

	"github.com/the-maldridge/authware"
	"github.com/the-maldridge/authware/internal/listing"
)

var (
	htpasswdFile string
	htgroupFile  string

	reloadMu   sync.Mutex
	reloadOnce sync.Once
	instances  []*htpasswdBackend
)

// registerReload adds h to the set of instances reloaded on SIGHUP,
// starting a single shared signal listener for the process.
func registerReload(h *htpasswdBackend) {
	reloadMu.Lock()
	instances = append(instances, h)
	reloadMu.Unlock()

	reloadOnce.Do(func() {
		rChan := make(chan os.Signal, 1)
		signal.Notify(rChan, syscall.SIGHUP)

		go func() {
			for range rChan {
				reloadMu.Lock()
				list := append([]*htpasswdBackend(nil), instances...)
				reloadMu.Unlock()

				for _, h := range list {
					if err := h.loadNames(); err != nil {
						slog.Warn("Error reloading names for listing", "error", err)
					}
					if err := h.f.Reload(nil); err != nil {
						slog.Warn("Error reloading htpasswd", "error", err)
					}
					if err := h.g.ReloadGroups(nil); err != nil {
						slog.Warn("Error reloading htgroup", "error", err)
					}
				}
				slog.Info("Reloaded htpasswd and htgroup")
			}
		}()
	})
}

type htpasswdBackend struct {
	f *htpasswd.File
	g *htpasswd.HTGroup

	// The htpasswd library cannot enumerate, so the names are read from
	// the files alongside it, and reloaded when it is.
	userFile, groupFile string
	names               atomic.Pointer[names]
}

type names struct{ users, groups []string }

func init() {
	htpasswdFile = os.Getenv("AUTHWARE_HTPASSWD_FILE")
	if htpasswdFile == "" {
		htpasswdFile = ".htpasswd"
	}

	htgroupFile = os.Getenv("AUTHWARE_HTGROUP_FILE")
	if htgroupFile == "" {
		htgroupFile = ".htgroup"
	}

	authware.RegisterFactory("htpasswd", New)
}

// New can be used to get a new instance of this backend
func New() (authware.Authenticator, error) {
	f, err := htpasswd.New(htpasswdFile, htpasswd.DefaultSystems, nil)
	if err != nil {
		return nil, err
	}

	g, err := htpasswd.NewGroups(htgroupFile, nil)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("htgroup file %q does not exist; create it (it may be empty): %w", htgroupFile, err)
		}
		return nil, err
	}

	x := htpasswdBackend{
		f:         f,
		g:         g,
		userFile:  htpasswdFile,
		groupFile: htgroupFile,
	}
	if err := x.loadNames(); err != nil {
		return nil, err
	}

	registerReload(&x)

	slog.Info("Initialized", "htpasswd", htpasswdFile, "htgroup", htgroupFile)
	return &x, nil
}
func (h *htpasswdBackend) AuthUserPassword(ctx context.Context, user, pass string) error {
	if !h.f.Match(user, pass) {
		slog.Debug("User unauthenticated", "user", user)
		return new(authware.ErrUnauthenticated)
	}

	return nil
}

func (h *htpasswdBackend) UserGroups(ctx context.Context, user string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, g := range h.g.GetUserGroups(user) {
		out[g] = struct{}{}
	}
	return out, nil
}

// ListUsers implements authware.UserLister.
func (h *htpasswdBackend) ListUsers(ctx context.Context, q authware.ListQuery) ([]string, bool, error) {
	users, truncated := listing.Apply(h.names.Load().users, q)
	return users, truncated, nil
}

// ListGroups implements authware.GroupLister.  Groups with no members are
// included.
func (h *htpasswdBackend) ListGroups(ctx context.Context, q authware.ListQuery) ([]string, bool, error) {
	groups, truncated := listing.Apply(h.names.Load().groups, q)
	return groups, truncated, nil
}

// loadNames re-reads both files for listing.  On error the previous names
// are kept.
func (h *htpasswdBackend) loadNames() error {
	users, err := firstFields(h.userFile)
	if err != nil {
		return err
	}
	groups, err := firstFields(h.groupFile)
	if err != nil {
		return err
	}
	h.names.Store(&names{users: users, groups: groups})
	return nil
}

// firstFields returns the text before the first colon of every entry in an
// htpasswd or htgroup file.
func firstFields(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		name, _, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

func (h *htpasswdBackend) Name() string {
	return "htpasswd"
}
