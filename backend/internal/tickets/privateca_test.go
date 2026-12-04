package tickets

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"governedcode/internal/scm"
)

func loopbackOnly(c *http.Client) *http.Client {
	tr := c.Transport.(*http.Transport)
	tr.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	tr.Proxy = nil
	return c
}

// A Jira server behind a private CA (VALIDATION_REPORT O3).
func TestTicketPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key":"SEC","name":"Security","displayName":"Bot"}`))
	}))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	c := Conn{Kind: "jira", BaseURL: srv.URL, AuthType: "bearer", Secret: "t", Config: Config{ProjectKey: "SEC"}}

	c.HTTP = loopbackOnly(connClient(false, ""))
	if _, err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "GC-CONN-1702") {
		t.Fatalf("untrusted private CA: %v", err)
	}
	c.HTTP = loopbackOnly(connClient(false, caPEM))
	if tc := c.HTTP.Transport.(*http.Transport).TLSClientConfig; tc.InsecureSkipVerify || tc.MinVersion < 0x0303 {
		t.Fatalf("TLS configuration: %+v", tc)
	}
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatalf("with the CA bundle: %v", err)
	}
}

// Jira and ServiceNow errors on a private CA carry GC-CONN-1702 (ticket
// creation used to report the generic GC-CONN-1250).
func TestTicketPrivateCAErrorCode(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	for _, kind := range []string{"jira", "servicenow"} {
		c := Conn{Kind: kind, BaseURL: srv.URL, AuthType: "bearer", Secret: "t", Config: Config{ProjectKey: "SEC"}}
		c.HTTP = loopbackOnly(connClient(false, ""))
		_, err := c.Check(context.Background())
		var hinted *scm.CAUntrustedError
		if !errors.As(err, &hinted) || scm.TLSDiagCode(err, "GC-CONN-1250") != scm.DiagCAUntrusted {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
