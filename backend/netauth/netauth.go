package netauth

import (
	"context"
	"log/slog"

	"github.com/spf13/viper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netauth/netauth/pkg/netauth"
	"github.com/the-maldridge/authware"
	"github.com/the-maldridge/authware/internal/listing"
)

func init() {
	authware.RegisterFactory("netauth", New)
}

type netAuthBackend struct {
	nacl *netauth.Client
}

// New obtains a new authentication service that uses the NetAuth
// backend.
func New() (authware.Authenticator, error) {
	viper.SetConfigName("config")
	viper.AddConfigPath("/etc/netauth/")
	viper.AddConfigPath("$HOME/.netauth")
	viper.AddConfigPath(".")
	if err := viper.ReadInConfig(); err != nil {
		slog.Error("Fatal error reading configuration", "error", err)
		return nil, err
	}

	// Grab a client
	c, err := netauth.New()
	if err != nil {
		slog.Error("Error during NetAuth initialization", "error", err)
		return nil, err
	}
	c.SetServiceName("authware")

	x := netAuthBackend{
		nacl: c,
	}

	return &x, nil
}

func (b *netAuthBackend) AuthUserPassword(ctx context.Context, user, pass string) error {
	err := b.nacl.AuthEntity(ctx, user, pass)
	if status.Code(err) != codes.OK {
		return err
	}
	return nil
}

func (b *netAuthBackend) UserGroups(ctx context.Context, user string) (map[string]struct{}, error) {
	groups, err := b.nacl.EntityGroups(ctx, user)
	// A name the server has never heard of is not a backend fault.
	if status.Code(err) == codes.NotFound {
		return nil, new(authware.ErrUnauthenticated)
	}
	if status.Code(err) != codes.OK {
		slog.Warn("RPC Error: ", "error", err)
		return nil, err
	}

	out := make(map[string]struct{})
	for _, g := range groups {
		out[g.GetName()] = struct{}{}
	}

	return out, nil
}

// netAuthSearchCap is the most results a NetAuth server returns for one
// search.
const netAuthSearchCap = 16000

// ListUsers implements authware.UserLister.  The server's search index
// does not match a name that is only an English stopword, such as "a".
func (b *netAuthBackend) ListUsers(ctx context.Context, q authware.ListQuery) ([]string, bool, error) {
	entities, err := b.nacl.EntitySearch(ctx, "ID:*")
	if status.Code(err) != codes.OK {
		return nil, false, err
	}
	all := make([]string, 0, len(entities))
	for _, e := range entities {
		all = append(all, e.GetID())
	}
	// The prefix is applied here, not in the search expression, because the
	// index tokenizes names and would not match across a "-" or ".".
	users, truncated := listing.Apply(all, q)
	return users, truncated || len(entities) >= netAuthSearchCap, nil
}

// ListGroups implements authware.GroupLister, with the same limits as
// ListUsers.
func (b *netAuthBackend) ListGroups(ctx context.Context, q authware.ListQuery) ([]string, bool, error) {
	found, err := b.nacl.GroupSearch(ctx, "Name:*")
	if status.Code(err) != codes.OK {
		return nil, false, err
	}
	all := make([]string, 0, len(found))
	for _, g := range found {
		all = append(all, g.GetName())
	}
	groups, truncated := listing.Apply(all, q)
	return groups, truncated || len(found) >= netAuthSearchCap, nil
}

func (b *netAuthBackend) Name() string {
	return "netauth"
}
