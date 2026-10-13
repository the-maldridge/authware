package authware

import (
	"context"
	"net/http"
)

// MultiAuthHandler tries to find a valid scheme and then perform auth
// using a given middleware.
func (b *BasicMiddleware) MultiAuthHandler() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, _, ok := r.BasicAuth(); ok {
				b.BasicHandler(next).ServeHTTP(w, r)
				return
			}
			if user, ok := b.sessionFromRequest(r); ok {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), UserKey{}, user)))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		})
	}
}
