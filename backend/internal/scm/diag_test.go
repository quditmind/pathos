package scm

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"governedcode/internal/platform/diag"
)

func TestDiagCode(t *testing.T) {
	cases := map[string]error{
		"GC-CONN-1003": fmt.Errorf("dial: %w", ErrBlockedAddress),
		"GC-CONN-1008": ErrTokenExpired,
		"GC-CONN-1007": &StatusError{Code: 401, Host: "h", kind: ErrAuth},
		"GC-CONN-1010": &StatusError{Code: 429, Host: "h", kind: ErrRateLimited},
		"GC-CONN-1009": &StatusError{Code: 403, Host: "h", kind: ErrForbidden},
		"GC-CONN-1011": &StatusError{Code: 404, Host: "h", kind: ErrNotFound},
		"GC-CONN-1012": &StatusError{Code: 503, Host: "h"},
		"GC-CONN-1020": ErrNotSupported,
		"GC-SYNC-1003": ErrInvalidPageToken,
		"GC-CONN-1004": newTransportError("h", x509.UnknownAuthorityError{}),
		"GC-CONN-1002": newTransportError("h", context.DeadlineExceeded),
		"GC-CONN-1001": newTransportError("h", errors.New("connection refused")),
	}
	for want, err := range cases {
		got := DiagCode(err)
		if got != want {
			t.Errorf("%v: got %q, want %q", err, got, want)
		}
		if _, ok := diag.Lookup(got); !ok {
			t.Errorf("%s is not in the catalogue", got)
		}
	}
	if DiagCode(errors.New("other")) != "" || DiagCode(nil) != "" {
		t.Error("non-provider errors have no code")
	}
}
