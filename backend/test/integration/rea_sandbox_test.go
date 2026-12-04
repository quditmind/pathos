//go:build integration

package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"governedcode/internal/authz"
	"governedcode/internal/rea"
)

// revmDocument is pathos-revm output (test data shaped like a real run of
// the in-repo probe fixture): a persistence attempt, a blocked connection,
// setuid(0), ptrace(PTRACE_TRACEME) and a mount attempt.
func revmDocument(sha, accel string) []byte {
	ev := func(seq int, name string, kv map[string]any) map[string]any {
		e := map[string]any{"seq": seq, "t_ms": seq * 3, "tool": "strace", "pid": 300, "name": name}
		for k, v := range kv {
			e[k] = v
		}
		return e
	}
	doc := map[string]any{"schema": rea.DynamicSchema, "artifact_sha256": sha,
		"vm": map[string]any{"accel": accel, "qemu": "10.0.13", "memory_mb": 2048, "vcpus": 1, "duration_ms": 900, "exit": "poweroff",
			"network": "none", "image_version": "3.1.0-1", "kernel_sha256": strings.Repeat("a", 64), "rootfs_sha256": strings.Repeat("b", 64)},
		"guest": map[string]any{"schema": "governedcode.rea.dynamic.guest/v1", "artifact_sha256": sha, "image_version": "3.1.0-1", "kernel": "6.12.120",
			"sample": map[string]any{"format": "elf", "arch": "x86_64", "linkage": "dynamic"},
			"runs":   []map[string]any{{"tool": "strace", "status": "ok", "exit_code": 0, "duration_ms": 300, "events": 7}},
			"events": []map[string]any{
				ev(1, "execve", map[string]any{"path": "/work/probe"}),
				ev(2, "openat", map[string]any{"path": "report.txt", "flags": "O_WRONLY|O_CREAT|O_TRUNC", "ret": "3"}),
				ev(3, "openat", map[string]any{"path": "/etc/cron.d/pathos-revm-test", "flags": "O_WRONLY|O_CREAT", "ret": "-1", "errno": "EACCES"}),
				ev(4, "connect", map[string]any{"family": "AF_INET", "addr": "192.0.2.1:443", "ret": "-1", "errno": "ENETUNREACH"}),
				ev(5, "setuid", map[string]any{"flags": "0", "ret": "-1", "errno": "EPERM"}),
				ev(6, "ptrace", map[string]any{"flags": "PTRACE_TRACEME", "ret": "0"}),
				ev(7, "mount", map[string]any{"path": "/mnt", "ret": "-1", "errno": "EPERM"}),
			},
			"output": "probe done"},
	}
	b, _ := json.Marshal(doc)
	return b
}

func TestReverseEngineeringSandbox(t *testing.T) {
	quietNotifications(t)
	h := newREAHarness(t)
	h.rea.RegisterSandbox(h.api)
	ctx := t.Context()
	admin := tmUser(t, authz.RoleSuperAdmin)
	analyst := tmUser(t, "security_analyst") // rea.run, not rea.execute
	viewer := tmUser(t, "viewer")
	repo := createRepo(t, "revm-"+uuid.NewString()[:6])

	setFlag(t, rea.Flag, true)
	setFlag(t, rea.SandboxFlag, false)
	t.Cleanup(func() { setFlag(t, rea.Flag, false); setFlag(t, rea.SandboxFlag, false) })
	if code, b := h.user(admin, "GET", "/api/v1/rea/sandbox/health", nil); code != 404 || !strings.Contains(fmt.Sprint(b), "GC-PLAT-1007") {
		t.Fatalf("sandbox flag off: %d %v", code, b)
	}
	setFlag(t, rea.SandboxFlag, true)
	if code, out := h.user(admin, "PUT", "/api/v1/rea/settings", map[string]any{"enabled_tools": []string{"radare2"}, "memory_mb": 2048,
		"timeout_minutes": 20, "input_policy": "own_builds_or_authorized", "decompiled_code_ai": "none"}); code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}

	data := []byte("\x7fELF in-repo probe fixture " + uuid.NewString())
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	art := h.uploadArtifact(admin, repo, "probe", data, "")
	tid := art["id"].(string)

	// --- untrusted: refused and audited, nothing queued ---------------------------
	code, out := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid})
	if code != 403 || !strings.Contains(fmt.Sprint(out), "GC-REA-1001") {
		t.Fatalf("an untrusted artifact must never be executed: %d %v", code, out)
	}
	var n int
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM scan_jobs WHERE target_id = $1 AND trigger = 'rea_dynamic'`, tid).Scan(&n)
	if n != 0 {
		t.Fatalf("a refused artifact was queued: %d", n)
	}
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action = 'rea.dynamic.refused' AND target_id = $1`, tid).Scan(&n)
	if n != 1 {
		t.Errorf("the refusal is audited: %d", n)
	}
	if code, _ := h.user(admin, "POST", "/api/v1/rea/artifacts/"+tid+"/authorizations", map[string]any{"reason": "in-repo probe fixture for the sandbox test"}); code != 201 {
		t.Fatalf("authorise: %d", code)
	}

	// --- no sandbox worker; then one without KVM: refused, never a fallback ---
	if _, err := appPool.Exec(ctx, `UPDATE workers SET last_seen_at = now() - interval '1 hour' WHERE scanners ? 'pathos-revm'`); err != nil {
		t.Fatal(err)
	}
	if code, out := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid}); code != 409 || !strings.Contains(fmt.Sprint(out), "GC-REA-1017") {
		t.Fatalf("no sandbox worker: %d %v", code, out)
	}
	// A static-tier worker does not count.
	_, sreg := h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": "rea-" + uuid.NewString()[:6], "family": "rea",
		"scanners": map[string]string{"pathos-rea": "pathos-rea test; radare2 6.2.6"}})
	staticToken := sreg["token"].(string)
	vmName := "rea-vm-" + uuid.NewString()[:6]
	_, vreg := h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": vmName, "family": "rea-vm",
		"scanners": map[string]string{"pathos-revm": "pathos-revm test; kvm no; guest 3.1.0-1; kernel 6.12.120; strace 6.1"}})
	vmToken := vreg["token"].(string)
	code, hl := h.user(viewer, "GET", "/api/v1/rea/sandbox/health", nil)
	if code != 200 || hl["worker_online"] != true || hl["kvm_available"] != false || hl["problem_code"] != "GC-REA-1013" || hl["guest_image_version"] != "3.1.0-1" {
		t.Fatalf("health without kvm: %d %v", code, hl)
	}
	if code, out := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid}); code != 409 || !strings.Contains(fmt.Sprint(out), "GC-REA-1013") {
		t.Fatalf("no kvm must be refused: %d %v", code, out)
	}
	_, vreg = h.worker(bootstrap, "POST", "/internal/worker/v1/register", map[string]any{"name": vmName, "family": "rea-vm",
		"scanners": map[string]string{"pathos-revm": "pathos-revm test; kvm yes; guest 3.1.0-1; kernel 6.12.120; strace 6.1; frida 17.30.2"}})
	vmToken = vreg["token"].(string)
	code, hl = h.user(viewer, "GET", "/api/v1/rea/sandbox/health", nil)
	if code != 200 || hl["ready"] != true || hl["kvm"] != "yes" {
		t.Fatalf("health: %d %v", code, hl)
	}

	// --- permissions and egress -------------------------------------------------
	if code, _ := h.user(analyst, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid}); code != 403 {
		t.Errorf("executing needs rea.execute: %d", code)
	}
	if code, out := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid, "egress": true,
		"egress_reason": "needs its licence server"}); code != 409 || !strings.Contains(fmt.Sprint(out), "GC-REA-1016") {
		t.Errorf("egress is off by default: %d %v", code, out)
	}
	if code, _ := h.user(analyst, "PUT", "/api/v1/rea/sandbox/settings", map[string]any{"tools": []string{"strace"}, "memory_mb": 2048, "vcpus": 1,
		"sample_seconds": 30, "egress_allowed": true}); code != 403 {
		t.Errorf("sandbox settings need scanners.manage: %d", code)
	}
	code, sst := h.user(admin, "PUT", "/api/v1/rea/sandbox/settings", map[string]any{"tools": []string{"strace", "frida", "qiling"}, "memory_mb": 2048,
		"vcpus": 1, "sample_seconds": 30, "egress_allowed": true})
	if code != 200 || sst["egress_allowed"] != true {
		t.Fatalf("sandbox settings: %d %v", code, sst)
	}
	if code, out := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid, "egress": true, "egress_reason": "short"}); code != 422 ||
		!strings.Contains(fmt.Sprint(out), "GC-REA-1016") {
		t.Errorf("egress without a reason: %d %v", code, out)
	}
	if _, err := appPool.Exec(ctx, `UPDATE rea_settings SET dynamic_egress_allowed = false WHERE organization_id = $1`, orgID); err != nil {
		t.Fatal(err)
	}

	// --- a run: own lane, KVM-only result, behaviours, decisions -----------------
	code, started := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid})
	if code != 202 {
		t.Fatalf("start: %d %v", code, started)
	}
	run := started["run"].(map[string]any)
	runID, jobID := run["id"].(string), run["scan_job_id"].(string)
	// Tools not installed on the worker (qiling) are not asked for.
	if run["trust_basis"] != "authorization" || run["egress"] != false || fmt.Sprint(run["tools"]) != "[strace frida]" {
		t.Fatalf("run: %v", run)
	}
	if code, j := h.worker(staticToken, "POST", "/internal/worker/v1/lease", map[string]any{}); code == 200 && j["job_id"] == jobID {
		t.Fatal("a static-tier worker leased a dynamic analysis")
	}
	code, lj := h.worker(vmToken, "POST", "/internal/worker/v1/lease", map[string]any{})
	if code != 200 || lj["job_id"] != jobID || lj["kind"] != "rea_dynamic" {
		t.Fatalf("the sandbox worker leases the run: %d %v", code, lj)
	}
	scs := lj["scanners"].([]any)
	if len(scs) != 1 || scs[0].(map[string]any)["key"] != "pathos-revm" {
		t.Fatalf("only pathos-revm runs: %v", scs)
	}
	if cfg := scs[0].(map[string]any)["config"].(map[string]any); cfg["egress"] != false || cfg["sample_seconds"].(float64) != 30 {
		t.Errorf("run configuration: %v", cfg)
	}
	if code, _ := h.worker(vmToken, "POST", "/internal/worker/v1/lease", map[string]any{}); code != 204 {
		t.Errorf("the sandbox worker leased something else: %d", code)
	}
	if code, r := h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+jobID+"/results", map[string]any{"scanner": "pathos-revm", "version": "test",
		"status": "succeeded", "duration_ms": 900, "output_gzip": gzB64(revmDocument(sha, "kvm"))}); code != 200 {
		t.Fatalf("upload: %d %v", code, r)
	}
	h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+jobID+"/complete", map[string]any{"status": "succeeded"})
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE last_scan_job_id = $1`, jobID).Scan(&n)
	if n != 0 {
		t.Errorf("a run creates no findings by itself: %d", n)
	}
	code, got := h.user(viewer, "GET", "/api/v1/rea/dynamic-runs/"+runID, nil)
	if code != 200 || got["status"] != "ready" || got["vm"].(map[string]any)["accel"] != "kvm" {
		t.Fatalf("run: %d %v", code, got)
	}
	code, evs := h.user(viewer, "GET", "/api/v1/rea/dynamic-runs/"+runID+"/events?category=flagged", nil)
	if code != 200 || evs["total"].(float64) != 5 {
		t.Errorf("flagged events: %d %v", code, evs)
	}
	code, bs := h.user(viewer, "GET", "/api/v1/rea/dynamic-runs/"+runID+"/behaviours", nil)
	behaviours := bs["behaviours"].([]any)
	if code != 200 || len(behaviours) != 5 {
		t.Fatalf("behaviours: %d %v", code, bs)
	}
	byRule := map[string]map[string]any{}
	for _, b := range behaviours {
		m := b.(map[string]any)
		byRule[m["rule_id"].(string)] = m
		if m["label"] != "proposal" || m["status"] != "proposed" || !strings.Contains(fmt.Sprint(m["evidence"]), "observed") {
			t.Errorf("behaviour: %v", m)
		}
	}
	for _, r := range []string{"rea.dynamic.persistence", "rea.dynamic.network.connect", "rea.dynamic.privilege.change", "rea.dynamic.anti_debug",
		"rea.dynamic.sandbox_tamper"} {
		if byRule[r] == nil {
			t.Errorf("missing behaviour %s", r)
		}
	}
	pers := byRule["rea.dynamic.persistence"]["id"].(string)
	if code, _ := h.user(viewer, "POST", "/api/v1/rea/dynamic-behaviours/"+pers+"/create-finding", nil); code != 403 {
		t.Errorf("a viewer cannot create a finding: %d", code)
	}
	code, cf := h.user(analyst, "POST", "/api/v1/rea/dynamic-behaviours/"+pers+"/create-finding", nil)
	if code != 201 || cf["status"] != "needs_review" {
		t.Fatalf("create finding: %d %v", code, cf)
	}
	var fstatus, fsev string
	if err := appPool.QueryRow(ctx, `SELECT status, severity FROM findings WHERE id = $1`, cf["finding_id"]).Scan(&fstatus, &fsev); err != nil ||
		fstatus != "needs_review" || fsev != "high" {
		t.Errorf("finding: %s %s %v", fstatus, fsev, err)
	}
	if code, _ := h.user(analyst, "POST", "/api/v1/rea/dynamic-behaviours/"+pers+"/create-finding", nil); code != 409 {
		t.Errorf("a decided behaviour cannot be created twice: %d", code)
	}
	anti := byRule["rea.dynamic.anti_debug"]["id"].(string)
	if code, _ := h.user(analyst, "POST", "/api/v1/rea/dynamic-behaviours/"+anti+"/dismiss", map[string]any{"reason": ""}); code != 422 {
		t.Errorf("dismiss needs a reason: %d", code)
	}
	if code, d := h.user(analyst, "POST", "/api/v1/rea/dynamic-behaviours/"+anti+"/dismiss", map[string]any{"reason": "the fixture probes this on purpose"}); code != 200 || d["status"] != "dismissed" {
		t.Errorf("dismiss: %d %v", code, d)
	}
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action IN ('rea.dynamic.start', 'rea.dynamic.behaviour.create_finding',
		'rea.dynamic.behaviour.dismiss') AND created_at > now() - interval '10 minutes'`).Scan(&n)
	if n < 3 {
		t.Errorf("decisions are audited: %d", n)
	}

	// --- a result that did not come from a KVM VM is refused -----------------------
	runAgain := func() (string, string) {
		code, s := h.user(admin, "POST", "/api/v1/rea/dynamic-runs", map[string]any{"target_id": tid})
		if code != 202 {
			t.Fatalf("start: %d %v", code, s)
		}
		r := s["run"].(map[string]any)
		if code, j := h.worker(vmToken, "POST", "/internal/worker/v1/lease", map[string]any{}); code != 200 || j["job_id"] != r["scan_job_id"] {
			t.Fatalf("lease: %d %v", code, j)
		}
		return r["id"].(string), r["scan_job_id"].(string)
	}
	r2, j2 := runAgain()
	h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+j2+"/results", map[string]any{"scanner": "pathos-revm", "version": "test",
		"status": "succeeded", "duration_ms": 1, "output_gzip": gzB64(revmDocument(sha, "tcg"))})
	h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+j2+"/complete", map[string]any{"status": "succeeded"})
	if _, g := h.user(admin, "GET", "/api/v1/rea/dynamic-runs/"+r2, nil); g["status"] != "failed" || g["error_code"] != "GC-REA-1005" {
		t.Errorf("a non-KVM result: %v", g)
	}
	_ = appPool.QueryRow(ctx, `SELECT count(*) FROM rea_dynamic_events WHERE run_id = $1`, r2).Scan(&n)
	if n != 0 {
		t.Errorf("a refused document stored events: %d", n)
	}
	// The worker's GC code reaches the run (no KVM in the runner).
	r3, j3 := runAgain()
	h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+j3+"/results", map[string]any{"scanner": "pathos-revm", "version": "test",
		"status": "failed", "duration_ms": 1, "error": "GC-REA-1013: KVM is not available in the sandbox runner; the artifact was not executed"})
	h.worker(vmToken, "POST", "/internal/worker/v1/jobs/"+j3+"/complete", map[string]any{"status": "failed", "error": "pathos-revm failed"})
	if _, g := h.user(admin, "GET", "/api/v1/rea/dynamic-runs/"+r3, nil); g["status"] != "failed" || g["error_code"] != "GC-REA-1013" {
		t.Errorf("a no-KVM failure: %v", g)
	}
	code, list := h.user(viewer, "GET", "/api/v1/rea/dynamic-runs?target_id="+tid, nil)
	if code != 200 || len(list["runs"].([]any)) != 3 {
		t.Errorf("history: %d %v", code, list)
	}
	// Leave the sandbox worker offline for the other tests.
	_, _ = appPool.Exec(ctx, `UPDATE workers SET last_seen_at = now() - interval '1 hour' WHERE scanners ? 'pathos-revm'`)
}
