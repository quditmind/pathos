//go:build live_ai

package worker

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"governedcode/internal/ai"
	"governedcode/internal/scanners"
)

// TestLiveAI runs the AI triage and fix flows end to end against a real
// model server (an OpenAI-compatible endpoint such as Ollama): a real
// Opengrep finding on a small Flask handler, the review prompt, the
// model's answer through the strict output validation and the approval
// policy, then a fix proposal and its verification (the diff applied with
// internal/aifix and Opengrep run on the original and the fixed file).
//
// It is opt-in and needs Opengrep and the Governed Code rules, so it runs in the
// worker-sast image: use scripts/test-live-ai.sh (make test-live-ai).
//
//	GOVERNED_CODE_LIVE_AI_URL    base URL, e.g. http://host.docker.internal:11434/v1
//	GOVERNED_CODE_LIVE_AI_MODEL  model name, e.g. qwen2.5-coder:3b
//	GOVERNED_CODE_LIVE_AI_REQUIRE_VERIFIED=true  fail when the model's fix does not
//	                      pass verification (default: report it; a small
//	                      model may propose a fix the verification rejects,
//	                      which is the verification doing its job)
func TestLiveAI(t *testing.T) {
	base, model := os.Getenv("GOVERNED_CODE_LIVE_AI_URL"), os.Getenv("GOVERNED_CODE_LIVE_AI_MODEL")
	if base == "" || model == "" {
		t.Skip("set GOVERNED_CODE_LIVE_AI_URL and GOVERNED_CODE_LIVE_AI_MODEL (scripts/test-live-ai.sh)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	p, err := ai.New(ai.Config{Kind: ai.SelfHosted, BaseURL: base, APIKey: os.Getenv("GOVERNED_CODE_LIVE_AI_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := p.Validate(ctx, model); err != nil {
		t.Fatalf("provider check (the connection test of Administration → AI): %v", err)
	}
	t.Logf("provider check passed in %s", time.Since(start).Round(time.Millisecond))

	rules := filepath.SplitList(os.Getenv("GOVERNED_CODE_RULES_DIRS"))
	a := New(Config{WorkDir: t.TempDir(), CacheDir: t.TempDir(), RulesDirs: rules}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tool, ok := a.tools[scanners.Opengrep]
	if !ok {
		t.Fatal("opengrep is not available: run in the worker-sast image")
	}
	src, err := os.ReadFile("testdata/live-ai/views.py")
	if err != nil {
		t.Fatal(err)
	}
	const path = "app/views.py"

	// 1. A real finding.
	before, _, err := a.scanFiles(ctx, tool, AIFixJob{ScannerKey: scanners.Opengrep}, filepath.Join(t.TempDir(), "scan"), map[string][]byte{path: src})
	if err != nil {
		t.Fatalf("opengrep: %v", err)
	}
	var rule string
	var line int
	for _, r := range before {
		if strings.HasSuffix(r.RuleID, "subprocess-shell-true") {
			rule, line = r.RuleID, r.Line
		}
	}
	if rule == "" {
		t.Fatalf("opengrep did not report subprocess-shell-true: %+v", before)
	}
	t.Logf("opengrep finding: %s at %s:%d", rule, path, line)

	// 2. Triage: the review prompt, the model, strict validation, policy.
	lines := strings.Split(string(src), "\n")
	ev := ai.Evidence{Scanner: scanners.Opengrep, Category: "sast", RuleID: rule, Title: "subprocess call with shell=True",
		Description: "A subprocess is started through the shell with a command built from request data (OS command injection).",
		Severity:    "high", CWE: []string{"CWE-78"}, FilePath: path, StartLine: &line,
		CodeContext: strings.Join(lines, "\n"), ContextStart: new(1)}
	ev.Repository.Environment, ev.Repository.Criticality, ev.Repository.Visibility = "production", "high", "internal"
	system, user, _ := ai.Prompt(ev, "", nil)
	start = time.Now()
	resp, err := p.Review(ctx, ai.Request{Model: model, Effort: "medium", System: system, User: user, Schema: ai.Schema()})
	if err != nil {
		t.Fatalf("triage call: %v", err)
	}
	out, err := ai.Validate(resp.JSON)
	if err != nil {
		t.Fatalf("triage answer rejected by the output validation: %v\n%s", err, resp.JSON)
	}
	d := ai.Decide(out, "high", "false_positives")
	t.Logf("triage (%s, %d+%d tokens, %s): verdict=%s confidence=%.2f severity=%s approval=%v status=%q\nrationale: %s",
		resp.Model, resp.InputTokens, resp.OutputTokens, time.Since(start).Round(time.Millisecond),
		out.Verdict, out.Confidence, out.SuggestedSeverity, d.NeedsApproval, d.NewStatus, out.Rationale)
	if out.Verdict == ai.FalsePositive && !d.NeedsApproval {
		t.Error("a false-positive verdict must never close a finding without approval")
	}

	// 3. Fix proposal and verification.
	in := ai.FixInput{Finding: ai.FixFinding{Scanner: scanners.Opengrep, Category: "sast", RuleID: rule, Title: ev.Title,
		Description: ev.Description, Severity: "high", CWE: ev.CWE, FilePath: path, StartLine: line, EndLine: line},
		File: ai.BuildFixRegion(path, src, line, line)}
	system, user, _ = ai.FixPrompt(in, "", nil)
	start = time.Now()
	resp, err = p.Review(ctx, ai.Request{Model: model, Effort: "medium", System: system, User: user, Schema: ai.FixSchema(), MaxOutputTokens: 8000})
	if err != nil {
		t.Fatalf("fix call: %v", err)
	}
	prop, err := ai.ValidateFix(resp.JSON)
	if err != nil {
		t.Fatalf("fix answer rejected: %v\n%s", err, resp.JSON)
	}
	t.Logf("fix proposal (%s, %d+%d tokens, %s): %s\n%s", resp.Model, resp.InputTokens, resp.OutputTokens,
		time.Since(start).Round(time.Millisecond), prop.Summary, prop.Diff)

	checkout := filepath.Join(t.TempDir(), "src")
	if err := writeTree(checkout, map[string][]byte{path: src}); err != nil {
		t.Fatal(err)
	}
	job := AIFixJob{FixID: "00000000-0000-0000-0000-00000000a11e", Phase: "verify", ScannerKey: scanners.Opengrep,
		RuleID: rule, FilePath: path, StartLine: line, Diff: prop.Diff}
	rep := a.verifyAIFix(ctx, job, checkout, filepath.Join(t.TempDir(), "ws"), aiFixReport{Phase: "verify", Status: "failed", BaseCommit: "live"})
	for _, s := range rep.Steps {
		t.Logf("verification step %s: %s: %s", s.Key, s.Status, s.Detail)
	}
	if apply := stepStatus(rep, "apply"); apply == "" {
		t.Fatalf("verification did not run: %+v", rep)
	}
	if rep.Status != "passed" {
		if os.Getenv("GOVERNED_CODE_LIVE_AI_REQUIRE_VERIFIED") == "true" {
			t.Fatalf("the fix was not verified: %s", rep.FailureReason)
		}
		t.Logf("NOTE: the model's fix was not verified (%s); the pipeline worked, the proposal did not pass", rep.FailureReason)
		return
	}
	if rep.ScanEvidence == nil || !rep.ScanEvidence.Verdict.Verified() || len(rep.Files) != 1 {
		t.Fatalf("passed without complete evidence: %+v", rep)
	}
	t.Logf("fix VERIFIED by %s %s", rep.ScanEvidence.Scanner, rep.ScanEvidence.ScannerVersion)
}
