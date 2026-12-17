// Package listing holds what every backend's listing has in common.
package listing

import (
	"slices"
	"strings"

	"github.com/the-maldridge/authware"
)

// Apply filters, sorts, deduplicates, and caps names according to q. The
// input is not modified.
func Apply(names []string, q authware.ListQuery) ([]string, bool) {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if strings.HasPrefix(name, q.Prefix) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if q.Limit > 0 && len(out) > q.Limit {
		return out[:q.Limit], true
	}
	return out, false
}
