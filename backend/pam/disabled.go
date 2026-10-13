//go:build !pam

package pam

import (
	"errors"

	"github.com/the-maldridge/authware"
)

func init() {
	authware.RegisterFactory("pam", func() (authware.Authenticator, error) {
		return nil, errors.New("pam backend not enabled; build with -tags pam (requires PAM headers)")
	})
}
