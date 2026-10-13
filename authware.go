package authware

import (
	"log/slog"
)

var (
	factories        map[string]Factory
	tokenFactories   map[string]TokenFactory
)

func init() {
	factories = make(map[string]Factory)
	tokenFactories = make(map[string]TokenFactory)
}

// RegisterFactory idempotently registers factories for later
// initialization.
func RegisterFactory(s string, f Factory) {
	if _, exists := factories[s]; exists {
		slog.Warn("AuthFactory name collission", "name", s)
		return
	}
	factories[s] = f
	slog.Debug("Registered Auth Mechanism", "mechanism", s)
}

// RegisterTokenFactory idempotently registers token factories for
// later initialization.
func RegisterTokenFactory(s string, f TokenFactory) {
	if _, exists := tokenFactories[s]; exists {
		slog.Warn("TokenFactory name collission", "name", s)
		return
	}
	tokenFactories[s] = f
	slog.Debug("Registered Token Mechanism", "mechanism", s)
}

// Initialize requests that an authenticator initialize and become
// ready, to be added to one or more middlewares.  This function is
// exposed so that authenticators can be consumed directly outside of
// middlewares.
func Initialize(s string) (Authenticator, error) {
	f, ok := factories[s]
	if !ok {
		slog.Error("Non existant mechanism requested", "mechanism", s)
		return nil, new(ErrDoesNotExist)
	}
	return f()
}

// InitializeToken requests that a token authenticator initialize and
// become ready, to be added to one or more middlewares.  This
// function is exposed so that token authenticators can be consumed
// directly outside of middlewares.
func InitializeToken(s string) (TokenAuthenticator, error) {
	f, ok := tokenFactories[s]
	if !ok {
		slog.Error("Non existant token mechanism requested", "mechanism", s)
		return nil, new(ErrDoesNotExist)
	}
	return f()
}
