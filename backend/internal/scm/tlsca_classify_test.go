package scm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// realUntrustedError returns the error of a real TLS handshake with a
// server whose (self-signed) certificate is not in the trust store.
func realUntrustedError(t *testing.T) error {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	c := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}}
	resp, err := c.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a self-signed server must not be trusted")
	}
	return err
}

func TestUntrustedCertificateClassification(t *testing.T) {
	raw := realUntrustedError(t)
	var ue *url.Error
	if !errors.As(raw, &ue) {
		t.Fatalf("expected a *url.Error: %T", raw)
	}
	for name, err := range map[string]error{
		"url error":         raw,
		"unwrapped":         ue.Err,
		"wrapped":           fmt.Errorf("jira unreachable: %w", ue.Err),
		"flattened":         errors.New("delivery: " + ue.Err.Error()),
		"hinted":            WithCAHint(ue.Err),
		"hinted and joined": errors.Join(errors.New("sync"), WithCAHint(raw)),
	} {
		if !UntrustedCertificate(err) {
			t.Errorf("%s: not recognised: %v", name, err)
		}
		if got := TLSDiagCode(err, "PTH-SYNC-1005"); got != DiagCAUntrusted {
			t.Errorf("%s: code %s, want %s", name, got, DiagCAUntrusted)
		}
	}

	h := WithCAHint(ue.Err)
	var cae *CAUntrustedError
	if !errors.As(h, &cae) || !strings.HasPrefix(h.Error(), DiagCAUntrusted+":") || !strings.Contains(h.Error(), "ca_bundle_pem") {
		t.Fatalf("hint: %v", h)
	}
	if WithCAHint(h) != h || strings.Count(WithCAHint(h).Error(), DiagCAUntrusted) != 1 {
		t.Error("WithCAHint must not add the hint twice")
	}
	if !UntrustedCertificateText(h.Error()) {
		t.Error("a stored hinted message must be recognised")
	}

	for _, other := range []error{nil, errors.New("HTTP 500"), context.DeadlineExceeded, errors.New("x509: certificate has expired")} {
		if UntrustedCertificate(other) || WithCAHint(other) != other || TLSDiagCode(other, "X") != "X" {
			t.Errorf("%v must not be classified as an untrusted CA", other)
		}
	}
}
