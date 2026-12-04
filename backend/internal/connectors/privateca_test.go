package connectors

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"governedcode/internal/scm"
)

// untrustedTLSError is the error of a real TLS handshake with a server
// whose self-signed certificate is not trusted (a private CA).
func untrustedTLSError(t *testing.T) error {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	c := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}}
	resp, err := c.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a self-signed server must not be trusted")
	}
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// Private-CA failures of the connections that take a CA bundle (webhooks,
// registries, Jira/ServiceNow) report GC-CONN-1702, which names the fix,
// rather than a generic code.
func TestPrivateCAFailuresReport1702(t *testing.T) {
	tlsErr := untrustedTLSError(t)
	hinted := scm.WithCAHint(tlsErr)
	// The webhook dispatcher stores the redacted message of the hinted
	// error; the check reads it back.
	stored := hinted.Error()

	cases := []struct {
		name string
		env  *Env
		tg   Target
	}{
		{"webhook (json)", &Env{Notify: fakeNotify{wh: WebhookCheck{Format: "json", LastStatus: "failed", LastError: stored}}}, target("webhook", nil)},
		{"slack", &Env{Notify: fakeNotify{wh: WebhookCheck{Format: "slack", LastStatus: "failed", LastError: stored}}}, target("slack", nil)},
		{"teams", &Env{Notify: fakeNotify{wh: WebhookCheck{Format: "teams", LastStatus: "failed", LastError: stored}}},
			target("teams", map[string]string{"host": "https://x.logic.azure.com"})},
		{"webhook (unhinted stored message)", &Env{Notify: fakeNotify{wh: WebhookCheck{Format: "json", LastStatus: "failed", LastError: tlsErr.Error()}}}, target("webhook", nil)},
		{"registry", &Env{Runtime: fakeRuntime{rErr: hinted}}, target("container_registry", nil)},
		{"registry (unhinted)", &Env{Runtime: fakeRuntime{rErr: tlsErr}}, target("container_registry", nil)},
		{"jira", &Env{Tickets: fakeTickets{err: fmt.Errorf("jira unreachable: %w", hinted)}}, target("jira", nil)},
		{"servicenow", &Env{Tickets: fakeTickets{err: fmt.Errorf("servicenow unreachable: %w", hinted)}}, target("servicenow", nil)},
	}
	for _, c := range cases {
		r := check(t, c.env, c.tg)
		if r.Status != StatusFailing || r.ErrorCode != scm.DiagCAUntrusted {
			t.Errorf("%s: got %s %s (%s), want failing %s", c.name, r.Status, r.ErrorCode, r.Message, scm.DiagCAUntrusted)
		}
	}

	// A webhook that failed for another reason keeps the generic code.
	r := check(t, &Env{Notify: fakeNotify{wh: WebhookCheck{Format: "json", LastStatus: "failed", LastError: "dial tcp: connection refused"}}}, target("webhook", nil))
	if r.ErrorCode != "GC-SYNC-1005" {
		t.Errorf("connection refused: %s", r.ErrorCode)
	}

	// The shared classifier: a hinted error is 1702, a bare TLS error of
	// a connection without CA bundles stays the generic TLS code.
	if got := Classify(fmt.Errorf("deliver: %w", hinted)); got != scm.DiagCAUntrusted {
		t.Errorf("Classify(hinted) = %s", got)
	}
	if got := Classify(tlsErr); got != "GC-CONN-1004" {
		t.Errorf("Classify(unhinted) = %s", got)
	}
}
