//go:build live_secrets

package worker

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Live secret validation tests (opt-in): scripts/test-live-secrets.sh
// (make test-live-secrets) runs them in the worker-core image next to a
// real Squid egress proxy (deploy/egress/squid.conf).
//
//   - TestLiveSecretValidationInvalid sends one deliberately invalid
//     credential, generated at random for this run in each provider's
//     format, to each provider's real read-only endpoint through the
//     proxy, and expects "inactive". No valid credential is used; one
//     request per provider (two for GitHub at most), at the default
//     rate of one per second. Azure Storage is left out: its endpoint is
//     a customer's own storage account host, not the provider's.
//   - TestLiveSecretValidationHTTPSMock runs the "active" path end to end
//     over TLS through a CONNECT proxy against a local HTTPS mock of
//     every provider (a CA made for the run). The valid path against the
//     real providers is NOT tested: that needs real live credentials.

var liveCA struct {
	once sync.Once
	cert *tls.Certificate
	err  error
}

// TestMain makes a throw-away CA and adds it to the system roots
// (SSL_CERT_DIR is read when the roots are first loaded), so the mock's
// certificate verifies like a real provider's.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "live-ca-")
	if err == nil {
		err = makeLiveCA(dir)
	}
	if err != nil {
		liveCA.err = err
	} else {
		sys := "/etc/ssl/certs"
		if v := os.Getenv("SSL_CERT_DIR"); v != "" {
			sys = v
		}
		os.Setenv("SSL_CERT_DIR", sys+":"+dir)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func makeLiveCA(dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Governed Code live test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, key)
	if err != nil {
		return err
	}
	liveCA.cert = &tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	return os.WriteFile(filepath.Join(dir, "live-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
}

// randFrom returns n random characters of alphabet.
func randFrom(t *testing.T, alphabet string, n int) string {
	t.Helper()
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

const (
	alnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	digits = "0123456789"
	hexLow = "0123456789abcdef"
	b32up  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b64ish = alnum + "/+"
)

// liveLines builds, for each provider, source lines holding a random
// credential in the provider's format (never a real one) and the rule
// name a scanner would report. Prefixes are split so that no complete
// credential-shaped literal is in the repository.
func liveLines(t *testing.T) map[string][2]string {
	r := func(a string, n int) string { return randFrom(t, a, n) }
	return map[string][2]string{
		"github":    {`token = "` + "gh" + "p_" + r(alnum, 36) + `"`, "github-pat"},
		"gitlab":    {`token = "` + "gl" + "pat-" + r(alnum, 20) + `"`, "gitlab-pat"},
		"slack":     {`token = "` + "xo" + "xb-" + r(digits, 12) + "-" + r(digits, 13) + "-" + r(alnum, 24) + `"`, "slack-bot-token"},
		"stripe":    {`key = "` + "sk" + "_test_" + r(alnum, 24) + `"`, "stripe-access-token"},
		"openai":    {`key = "` + "sk" + "-proj-" + r(alnum, 20) + "T3Blbk" + "FJ" + r(alnum, 20) + `"`, "openai-api-key"},
		"anthropic": {`key = "` + "sk" + "-ant-api03-" + r(alnum, 80) + `"`, "anthropic-api-key"},
		"sendgrid":  {`key = "` + "S" + "G." + r(alnum, 22) + "." + r(alnum, 43) + `"`, "sendgrid-api-token"},
		"npm":       {`token = "` + "np" + "m_" + r(alnum, 36) + `"`, "npm-access-token"},
		"google":    {`key = "` + "AI" + "za" + r(alnum, 35) + `"`, "gcp-api-key"},
		"aws": {`aws_access_key_id = "` + "AK" + "IA" + r(b32up, 16) + `"` + "\n" +
			`aws_secret_access_key = "` + r(b64ish, 40) + `"`, "aws-access-token"},
		"twilio": {`sid = "` + "A" + "C" + r(hexLow, 32) + `"` + "\n" + `auth_token = "` + r(hexLow, 32) + `"`, "twilio-api-key"},
	}
}

func liveCandidate(t *testing.T, provider string, l [2]string) secretCandidate {
	t.Helper()
	lines := strings.Split(l[0], "\n")
	cand, ok := recognize(lines, 1, []string{l[1]})
	if !ok || cand.Provider != provider {
		t.Fatalf("%s: the generated credential was not recognized (got %q)", provider, cand.Provider)
	}
	if cand.Reason != "" {
		t.Fatalf("%s: recognized but not checkable: %s", provider, cand.Reason)
	}
	return cand
}

func TestLiveSecretValidationInvalid(t *testing.T) {
	if os.Getenv("GOVERNED_CODE_LIVE_SECRETS") != "true" || proxyURL() == "" {
		t.Skip("set GOVERNED_CODE_LIVE_SECRETS=true and HTTPS_PROXY (scripts/test-live-secrets.sh)")
	}
	ls := liveLines(t)
	var providers []string
	for p := range ls {
		providers = append(providers, p)
	}
	c := newSecretChecker(SecretValidationConfig{Providers: providers, RatePerSecond: 1, MaxChecks: 20}, false, nil)
	for _, p := range []string{"github", "gitlab", "slack", "stripe", "openai", "anthropic", "sendgrid", "npm", "google", "aws", "twilio"} {
		cand := liveCandidate(t, p, ls[p])
		v := c.check(t.Context(), cand)
		t.Logf("%-9s %-8s HTTP %d %s: %s", p, v.Status, v.HTTPStatus, v.Endpoint, v.Detail)
		if v.Status != "inactive" {
			t.Errorf("%s: an invalid credential must be reported inactive, got %s (HTTP %d): %s", p, v.Status, v.HTTPStatus, v.Detail)
		}
		for _, s := range cand.secretValues() {
			if strings.Contains(v.Detail, s) || strings.Contains(v.Identity, s) {
				t.Errorf("%s: the verdict contains the credential", p)
			}
		}
	}
	if c.checks > 11 {
		t.Errorf("%d checks for 11 credentials", c.checks)
	}
}

// connectProxy is a minimal CONNECT proxy that only tunnels to allow.
type connectProxy struct {
	allow   string
	tunnels int
	mu      sync.Mutex
}

func (p *connectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Host != p.allow {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	up, err := net.Dial("tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, _ := w.(http.Hijacker)
	conn, buf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	p.mu.Lock()
	p.tunnels++
	p.mu.Unlock()
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	go func() { _, _ = io.Copy(up, bufio.NewReader(buf)); up.Close() }()
	_, _ = io.Copy(conn, up)
	conn.Close()
}

func TestLiveSecretValidationHTTPSMock(t *testing.T) {
	if os.Getenv("GOVERNED_CODE_LIVE_SECRETS") != "true" {
		t.Skip("set GOVERNED_CODE_LIVE_SECRETS=true (scripts/test-live-secrets.sh)")
	}
	if liveCA.err != nil {
		t.Fatal(liveCA.err)
	}
	ls := liveLines(t)
	var mu sync.Mutex
	seen := map[string]http.Header{}
	mock := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch p := r.URL.Path; {
		case p == "/user":
			_, _ = io.WriteString(w, `{"login":"mock-user"}`)
		case p == "/api/v4/user":
			_, _ = io.WriteString(w, `{"username":"mock-user"}`)
		case p == "/api/auth.test":
			_, _ = io.WriteString(w, `{"ok":true,"team_id":"T0MOCK","user_id":"U0MOCK"}`)
		case p == "/v1/balance":
			_, _ = io.WriteString(w, `{"livemode":false}`)
		case p == "/v1/models" && r.Header.Get("X-Api-Key") != "":
			w.Header().Set("Anthropic-Organization-Id", "mock-org")
			_, _ = io.WriteString(w, `{"data":[]}`)
		case p == "/v1/models":
			w.Header().Set("Openai-Organization", "mock-org")
			_, _ = io.WriteString(w, `{"data":[]}`)
		case p == "/v3/scopes":
			_, _ = io.WriteString(w, `{"scopes":["mail.send"]}`)
		case p == "/-/whoami":
			_, _ = io.WriteString(w, `{"username":"mock-user"}`)
		case p == "/v1beta/models":
			_, _ = io.WriteString(w, `{"models":[]}`)
		case strings.HasPrefix(p, "/2010-04-01/Accounts/"):
			_, _ = io.WriteString(w, `{"status":"active"}`)
		case p == "/" && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>000000000000</Account>`+
				`<Arn>arn:aws:iam::000000000000:user/mock</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		default:
			http.NotFound(w, r)
		}
	}))
	mock.TLS = &tls.Config{Certificates: []tls.Certificate{*liveCA.cert}}
	mock.StartTLS()
	defer mock.Close()
	host := strings.TrimPrefix(mock.URL, "https://")
	px := &connectProxy{allow: host}
	ps := httptest.NewServer(px)
	defer ps.Close()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("HTTPS_PROXY", ps.URL)
	prev := testBaseURLs
	testBaseURLs = map[string]string{}
	t.Cleanup(func() { testBaseURLs = prev })
	var providers []string
	for p := range ls {
		providers = append(providers, p)
		testBaseURLs[p] = mock.URL
	}
	c := newSecretChecker(SecretValidationConfig{Providers: providers, RatePerSecond: 10, MaxChecks: 20}, false, nil)
	for _, p := range []string{"github", "gitlab", "slack", "stripe", "openai", "anthropic", "sendgrid", "npm", "google", "aws", "twilio"} {
		v := c.check(t.Context(), liveCandidate(t, p, ls[p]))
		t.Logf("%-9s %-8s HTTP %d identity=%q: %s", p, v.Status, v.HTTPStatus, v.Identity, v.Detail)
		if v.Status != "active" {
			t.Errorf("%s: want active from the HTTPS mock, got %s: %s", p, v.Status, v.Detail)
		}
	}
	if px.tunnels == 0 {
		t.Error("no request went through the CONNECT proxy")
	}
	if u, _ := url.Parse(mock.URL); u.Scheme != "https" {
		t.Fatal("mock must be HTTPS")
	}
}
