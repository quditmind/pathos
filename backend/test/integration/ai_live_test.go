//go:build integration && live_ai

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"governedcode/internal/ai"
	"governedcode/internal/auth"
	"governedcode/internal/authz"
	"governedcode/internal/org"
	"governedcode/internal/platform/crypto"
	"governedcode/internal/secrets"
)

// TestLiveAIService runs AI triage through the API, the review worker and
// the database against a real model server (no stub provider): creating a
// self-hosted provider (its connection check calls the model), a
// configuration, a review request, the worker step, the stored review and
// its evidence record. scripts/test-live-ai.sh runs it (make test-live-ai).
func TestLiveAIService(t *testing.T) {
	base, model := os.Getenv("GOVERNED_CODE_LIVE_AI_URL"), os.Getenv("GOVERNED_CODE_LIVE_AI_MODEL")
	if base == "" || model == "" {
		t.Skip("set GOVERNED_CODE_LIVE_AI_URL and GOVERNED_CODE_LIVE_AI_MODEL (scripts/test-live-ai.sh)")
	}
	ctx := t.Context()
	kr, _ := crypto.NewKeyring(map[int][]byte{1: testKey})
	az := &authz.Authorizer{H: &org.Hierarchy{DB: appPool, OrgID: orgID}}
	// The real provider: NewProvider is nil, LocalHTTP is what the API
	// uses for self-hosted servers (a plain client, private addresses).
	aiSvc := &ai.Service{DB: appPool, Authz: az, Secrets: &secrets.Store{Keys: kr}, Log: log, Principal: auth.PrincipalFrom,
		LocalHTTP: &http.Client{Timeout: 10 * time.Minute}}
	mux := http.NewServeMux()
	aiSvc.Register(mux)
	call := func(p *authz.Principal, method, path string, body any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	var prevDefault *uuid.UUID
	_ = appPool.QueryRow(ctx, `UPDATE ai_configurations SET is_default = false WHERE organization_id = $1 AND is_default AND archived_at IS NULL
		RETURNING id`, orgID).Scan(&prevDefault)
	var myConfig string
	t.Cleanup(func() {
		bg := context.Background()
		if myConfig != "" {
			_, _ = appPool.Exec(bg, `UPDATE ai_configurations SET is_default = false, archived_at = now() WHERE id = $1`, myConfig)
		}
		if prevDefault != nil {
			_, _ = appPool.Exec(bg, `UPDATE ai_configurations SET is_default = true WHERE id = $1`, *prevDefault)
		}
	})

	admin := principalWithRole(t, authz.RoleSuperAdmin)
	analyst := principalWithRole(t, "security_analyst")

	start := time.Now()
	code, prov := call(admin, "POST", "/api/v1/ai/providers", map[string]any{"name": "Live " + uuid.NewString()[:6], "kind": "self_hosted",
		"base_url": base, "test_model": model})
	if code != 201 || prov["status"] != "ok" {
		t.Fatalf("create provider (live connection check): %d %v", code, prov)
	}
	t.Logf("provider created, connection check %q in %s", prov["status_message"], time.Since(start).Round(time.Millisecond))
	code, cfg := call(admin, "POST", "/api/v1/ai/configurations", map[string]any{"name": "Live", "provider_id": prov["id"], "model": model,
		"effort": "medium", "auto_review": false, "approval_policy": "false_positives", "categories": []string{"sast"}, "min_severity": "low",
		"send_code_context": true})
	if code != 201 {
		t.Fatalf("create configuration: %d %v", code, cfg)
	}
	myConfig, _ = cfg["id"].(string)

	repo := createRepo(t, "live-ai-"+uuid.NewString()[:6])
	snippet := "def ping():\n    host = request.args.get(\"host\", \"\")\n    output = subprocess.check_output(\"ping -c 1 \" + host, shell=True)\n    return output\n"
	f := uuid.Must(uuid.NewV7())
	if _, err := appPool.Exec(ctx, `INSERT INTO findings (id, organization_id, repository_id, fingerprint, category, scanner_keys, rule_id,
		title, description, severity, file_path, start_line, snippet, snippet_start_line)
		VALUES ($1, $2, $3, $4, 'sast', '{opengrep}', 'governedcode.python.subprocess-shell-true', 'subprocess call with shell=True',
		'A subprocess is started through the shell with a command built from request data.', 'high', 'app/views.py', 11, $5, 9)`,
		f, orgID, repo, uuid.NewString(), snippet); err != nil {
		t.Fatal(err)
	}
	if code, out := call(analyst, "POST", "/api/v1/findings/"+f.String()+"/ai-review", nil); code != 202 {
		t.Fatalf("request review: %d %v", code, out)
	}
	start = time.Now()
	n, err := aiSvc.ProcessOne(ctx)
	if n != 1 || err != nil {
		var ais string
		_ = appPool.QueryRow(ctx, `SELECT ai_status FROM findings WHERE id = $1`, f).Scan(&ais)
		t.Fatalf("review worker: processed %d, err %v, finding ai_status %q", n, err, ais)
	}
	_, revs := call(analyst, "GET", "/api/v1/findings/"+f.String()+"/ai-reviews", nil)
	items, _ := revs["items"].([]any)
	if len(items) == 0 {
		var ais string
		_ = appPool.QueryRow(ctx, `SELECT ai_status FROM findings WHERE id = $1`, f).Scan(&ais)
		t.Fatalf("no review stored (finding ai_status %q): %v", ais, revs)
	}
	rv := items[0].(map[string]any)
	t.Logf("review in %s: status=%v verdict=%v confidence=%v model=%v\nrationale: %v", time.Since(start).Round(time.Millisecond),
		rv["status"], rv["verdict"], rv["confidence"], rv["model"], rv["rationale"])
	switch rv["verdict"] {
	case ai.TruePositive, ai.NeedsReview:
	case ai.FalsePositive:
		if rv["status"] != "pending_approval" {
			t.Errorf("a false-positive verdict must wait for approval: %v", rv["status"])
		}
	default:
		t.Fatalf("unexpected verdict: %v", rv)
	}
	if s, _ := rv["transmitted_sha256"].(string); len(s) != 64 {
		t.Errorf("transmitted_sha256 missing: %v", rv)
	}
	var evidence int
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM ai_evidence_records WHERE organization_id = $1 AND created_at > now() - interval '30 minutes'`, orgID).Scan(&evidence)
	t.Logf("AI evidence records in the last 30 minutes: %d", evidence)
}
