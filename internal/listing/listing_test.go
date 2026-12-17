package listing

import (
	"slices"
	"testing"

	"github.com/the-maldridge/authware"
)

func TestApply(t *testing.T) {
	in := []string{"bob", "alice", "alan", "bob"}
	for _, tc := range []struct {
		q         authware.ListQuery
		want      []string
		truncated bool
	}{
		{authware.ListQuery{}, []string{"alan", "alice", "bob"}, false},
		{authware.ListQuery{Prefix: "al"}, []string{"alan", "alice"}, false},
		{authware.ListQuery{Limit: 2}, []string{"alan", "alice"}, true},
		{authware.ListQuery{Limit: 3}, []string{"alan", "alice", "bob"}, false},
	} {
		got, truncated := Apply(in, tc.q)
		if !slices.Equal(got, tc.want) || truncated != tc.truncated {
			t.Errorf("Apply(%+v) = %v, %v; want %v, %v", tc.q, got, truncated, tc.want, tc.truncated)
		}
	}
}
