package authware

import (
	"context"
	"net/http"
	"time"

	"github.com/meehow/securebytes"
)

// A Factory is an initializer that makes a concrete insantiation of
// an auth method.
type Factory func() (Authenticator, error)

// A TokenFactory is an initializer that makes a concrete
// instantiation of a token auth method.
type TokenFactory func() (TokenAuthenticator, error)

// Authenticator authenticates a user based on some information they
// have provided.  If an authenticator cannot satisfy a given request,
// it should return non-nil and the next authenticator in the chain
// will be tried.  If no authenticator matches, then the request will
// be rejected.
type Authenticator interface {
	AuthUserPassword(context.Context, string, string) error
	UserGroups(context.Context, string) (map[string]struct{}, error)
	Name() string
}

// TokenAuthenticator authenticates a request using an opaque API
// token.  Unlike Authenticator, the client supplies only the token;
// the backend resolves it to a User (identity and groups).
type TokenAuthenticator interface {
	// AuthToken looks up token and returns the resolved User, or an
	// error if the token is unknown, invalid, or expired.
	// Implementors should not set User.AuthedBy; the middleware
	// stamps it.
	AuthToken(context.Context, string) (User, error)
	// Name returns the mechanism name.
	Name() string
}

// The UserKey type exists purely as a key to insert into the
// http.Request contxt so that a user can be fished out by
// applications that want to have access to it later.
type UserKey struct{}

// UserFromContext returns the User stored in ctx by an authware
// middleware, and false if none is present.
func UserFromContext(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(UserKey{}).(User)
	return u, ok
}

// User is the normalized type that is returned for any authenticated
// entity.
type User struct {
	// Identity is whatever was passed as the user identifier.
	// This is a user controlled value, and may not be identical
	// to what was passed into the authentication backend by any
	// of the authenticators.
	Identity string

	// Groups is a map of group names that the user possesses.
	// This will be normalized by a backend as just the name, not
	// any path elements that may be required such as in an LDAP
	// context.
	Groups map[string]struct{}

	// AuthedBy specifies which backend successfully identified
	// this user.
	AuthedBy string
}

// Middleware defines a function that can sit in the handler chain and
// potentially modify the response.
type Middleware func(http.Handler) http.Handler

// BasicMiddleware inserts HTTP basic auth requirements into the
// handler chain.
type BasicMiddleware struct {
	a []Authenticator

	ta []TokenAuthenticator

	sb *securebytes.SecureBytes

	strictGroups bool
}

// Session contains the information that is encoded into the session
// cookie.
type Session struct {
	Expires time.Time
	User    User
}

// ListQuery narrows a listing.
type ListQuery struct {
	// Prefix keeps only names starting with it. Matching follows the
	// backend's own case rules.
	Prefix string

	// Limit caps the number of names returned. Zero or less means no cap.
	Limit int
}

// UserLister is an optional interface for an Authenticator whose backend
// can enumerate its users.  Callers discover it with a type assertion; a
// backend that cannot enumerate does not implement it.
type UserLister interface {
	// ListUsers returns matching user names, sorted.  truncated reports
	// that there were more than were returned, in which case which ones
	// were kept is up to the backend.
	ListUsers(context.Context, ListQuery) (names []string, truncated bool, err error)
}

// GroupLister is an optional interface for an Authenticator whose backend
// can enumerate its groups.  It behaves as UserLister does.
type GroupLister interface {
	ListGroups(context.Context, ListQuery) (names []string, truncated bool, err error)
}
