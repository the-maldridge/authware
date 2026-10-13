// Package apitoken provides an authware token backend that resolves
// opaque API tokens to a user.
//
// The lookup is a pluggable function. The default New() resolves
// tokens from a file (AUTHWARE_APITOKEN_FILE, default ".apitokens")
// in which each line is:
//
//	<sha256-hex> <identity> [group1,group2,...]
//
// Tokens are stored as SHA-256 digests so the file holds no usable
// secrets. Use NewWithLookup to back the mechanism with any other
// store (database, HTTP service, ...).
package apitoken

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/the-maldridge/authware"
)

func init() {
	authware.RegisterTokenFactory("apitoken", New)
}

// LookupFunc resolves an API token to an identity and a set of
// groups. It returns an error if the token is unknown, invalid, or
// expired.
type LookupFunc func(ctx context.Context, token string) (identity string, groups map[string]struct{}, err error)

type apiTokenBackend struct {
	lookup LookupFunc
}

// New obtains a new token authentication service that resolves tokens
// from AUTHWARE_APITOKEN_FILE (default ".apitokens").
func New() (authware.TokenAuthenticator, error) {
	path := os.Getenv("AUTHWARE_APITOKEN_FILE")
	if path == "" {
		path = ".apitokens"
	}

	tokens, err := loadTokens(path)
	if err != nil {
		slog.Error("Error loading apitoken file", "file", path, "error", err)
		return nil, err
	}

	return &apiTokenBackend{lookup: fileLookup(tokens)}, nil
}

// NewWithLookup backs the mechanism with any store (database, HTTP
// service, ...).
func NewWithLookup(lookup LookupFunc) authware.TokenAuthenticator {
	return &apiTokenBackend{lookup: lookup}
}

func (b *apiTokenBackend) AuthToken(ctx context.Context, token string) (authware.User, error) {
	identity, groups, err := b.lookup(ctx, token)
	if err != nil {
		return authware.User{}, err
	}
	return authware.User{Identity: identity, Groups: groups}, nil
}

func (b *apiTokenBackend) Name() string {
	return "apitoken"
}

// tokenEntry is a single parsed line of the token file.
type tokenEntry struct {
	identity string
	groups   map[string]struct{}
}

// loadTokens parses the token file into a map keyed by the lowercase
// hex SHA-256 digest of the token.
func loadTokens(path string) (map[string]tokenEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]tokenEntry)
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, fmt.Errorf("line %d: expected 2 or 3 fields, got %d", lineNo, len(fields))
		}
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("line %d: digest must be a 32-byte hex string", lineNo)
		}
		entry := tokenEntry{identity: fields[1], groups: make(map[string]struct{})}
		if len(fields) == 3 {
			for _, g := range strings.Split(fields[2], ",") {
				if g = strings.TrimSpace(g); g != "" {
					entry.groups[g] = struct{}{}
				}
			}
		}
		out[strings.ToLower(fields[0])] = entry
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// fileLookup returns a LookupFunc that resolves a token by its
// SHA-256 digest against a preloaded set.
func fileLookup(tokens map[string]tokenEntry) LookupFunc {
	return func(ctx context.Context, token string) (string, map[string]struct{}, error) {
		sum := sha256.Sum256([]byte(token))
		digest := hex.EncodeToString(sum[:])
		entry, ok := tokens[digest]
		if !ok {
			return "", nil, new(authware.ErrUnauthenticated)
		}
		return entry.identity, entry.groups, nil
	}
}
