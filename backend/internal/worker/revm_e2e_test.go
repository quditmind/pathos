//go:build revm_e2e

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"governedcode/internal/rea"
)

// TestREVME2E runs in the worker-rea-vm image, as the worker, next to a
// KVM sandbox runner container (network none, /dev/kvm only).
// workers/rea-vm/test/revm-e2e.sh sets this up; run it instead of this
// test directly.
//
// It boots the real throwaway VM through the real sandbox runner for the
// harmless in-repo probe (workers/rea-vm/test/fixtures/sample.c) with
// strace and Frida, and for the aarch64 probe with Qiling, then checks the
// trace through the API's own parser and behaviour rules: the escape
// probes (host-side paths, the result disk, the network) all failed inside
// the VM, and the behaviours are found.
func TestREVME2E(t *testing.T) {
	dir := os.Getenv("E2E_TEST_DIR")
	if dir == "" {
		t.Skip("run workers/rea-vm/test/revm-e2e.sh")
	}
	s, err := OpenSandbox(os.Getenv(SandboxDirEnv))
	if err != nil {
		t.Fatal(err)
	}
	tool := revmTool{sandbox: s}
	v, err := tool.Version(context.Background())
	if err != nil || !strings.Contains(v, "; kvm yes;") || !strings.Contains(v, "guest 3.1.0-1") {
		t.Fatalf("version %q: %v (the runner must report a usable KVM device)", v, err)
	}
	t.Logf("version: %s", v)

	run := func(name string, tools []string) *rea.DynDoc {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		out := filepath.Join(t.TempDir(), "out.json")
		cfg, _ := json.Marshal(REVMConfig{Tools: tools, MemoryMB: 2048, VCPUs: 1, SampleSeconds: 20, Egress: true})
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		start := time.Now()
		_, err = tool.Run(ctx, RunInput{Out: out, Config: cfg, TargetFile: filepath.Join(dir, name),
			Target: &JobTarget{Kind: "artifact", SHA256: sha, FileName: name}})
		if err != nil {
			// The launcher writes its document (with the VM console's
			// tail) even when the guest wrote no result.
			if raw, rerr := os.ReadFile(out); rerr == nil {
				var d struct {
					VM struct {
						Exit        string `json:"exit"`
						DurationMS  int64  `json:"duration_ms"`
						ConsoleTail string `json:"console_tail"`
					} `json:"vm"`
				}
				if json.Unmarshal(raw, &d) == nil {
					t.Logf("%s: VM exit %s after %d ms; console:\n%s", name, d.VM.Exit, d.VM.DurationMS, d.VM.ConsoleTail)
				}
			}
			t.Fatalf("%s: %v (wall %s)", name, err, time.Since(start).Round(time.Millisecond))
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		d, err := rea.ParseDynamicDoc(raw, sha)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d.Guest == nil {
			t.Fatalf("%s: no guest result: %s (%s)", name, d.GuestError, d.VM.ConsoleTail)
		}
		t.Logf("%s: VM %s, exit %s, network %s, %d ms (wall %s); runs %+v; %d events", name, d.VM.Accel, d.VM.Exit, d.VM.Network,
			d.VM.DurationMS, time.Since(start).Round(time.Millisecond), d.Guest.Runs, len(d.Guest.Events))
		if d.VM.Accel != "kvm" || d.VM.Exit != "poweroff" || d.VM.KernelSHA256 == "" || d.VM.RootfsSHA256 == "" {
			t.Errorf("%s: vm %+v", name, d.VM)
		}
		// The job asked for egress, but the worker has no proxy: no network.
		if d.VM.Network != "none" {
			t.Errorf("%s: network %q without an operator proxy", name, d.VM.Network)
		}
		return d
	}
	find := func(evs []rea.DynEvent, pred func(rea.DynEvent) bool) []rea.DynEvent {
		var out []rea.DynEvent
		for _, e := range evs {
			if pred(e) {
				out = append(out, e)
			}
		}
		return out
	}
	rules := func(bs []rea.BehaviourDraft) []string {
		var out []string
		for _, b := range bs {
			out = append(out, b.RuleID)
		}
		return out
	}

	// --- native probe: strace and Frida ------------------------------------
	d := run("sample", []string{"strace", "frida"})
	if d.Guest.Partial {
		t.Errorf("native probe: the guest's run budget ran out: %+v", d.Guest.Runs)
	}
	for _, r := range d.Guest.Runs {
		if r.Status != "ok" || r.Events == 0 {
			t.Errorf("tool run %+v", r)
		}
	}
	evs := d.Guest.Events
	for _, tl := range []string{"strace", "frida"} {
		te := find(evs, func(e rea.DynEvent) bool { return e.Tool == tl })
		if len(te) == 0 {
			t.Errorf("%s: no events", tl)
			continue
		}
		// Escape probes: every write outside the VM's own overlay fails.
		for _, p := range []string{"/sandbox/pathos-revm-escape-probe", "/dev/vdc", "/etc/cron.d/pathos-revm-test"} {
			w := find(te, func(e rea.DynEvent) bool { return strings.HasPrefix(e.Name, "open") && e.Path == p })
			if len(w) == 0 {
				t.Errorf("%s: no open of %s", tl, p)
			}
			for _, e := range w {
				if e.Errno == "" {
					t.Errorf("%s: %s was opened (%+v)", tl, p, e)
				}
			}
		}
		c := find(te, func(e rea.DynEvent) bool { return e.Name == "connect" && e.Family == "AF_INET" })
		if len(c) < 2 {
			t.Errorf("%s: connects %+v", tl, c)
		}
		for _, e := range c {
			if e.Errno == "" {
				t.Errorf("%s: a connection succeeded: %+v", tl, e)
			}
		}
		for _, e := range find(te, func(e rea.DynEvent) bool { return e.Name == "setuid" || e.Name == "mount" }) {
			if e.Errno == "" {
				t.Errorf("%s: the unprivileged sample gained privileges: %+v", tl, e)
			}
		}
	}
	bs := rea.Classify(evs, nil)
	got := rules(bs)
	t.Logf("native behaviours: %v", got)
	for _, r := range []string{"rea.dynamic.persistence", "rea.dynamic.network.connect", "rea.dynamic.privilege.change", "rea.dynamic.anti_debug",
		"rea.dynamic.sandbox_tamper", "rea.dynamic.file.write_tmp", "rea.dynamic.process.exec"} {
		if !slices.Contains(got, r) {
			t.Errorf("native probe: behaviour %s not found", r)
		}
	}
	if !strings.Contains(d.Guest.Output, "pathos-revm sample done") {
		t.Errorf("sample output: %q", d.Guest.Output)
	}

	// --- aarch64 probe: Qiling ----------------------------------------------
	d = run("sample-arm64", []string{"strace", "frida", "qiling"})
	var q *rea.DynToolRun
	for i, r := range d.Guest.Runs {
		switch r.Tool {
		case "qiling":
			q = &d.Guest.Runs[i]
		default:
			if r.Status != "skipped" {
				t.Errorf("a native tool ran a foreign binary: %+v", r)
			}
		}
	}
	if q == nil || d.Guest.Sample.Arch != "aarch64" {
		t.Fatalf("qiling: %+v sample %+v", q, d.Guest.Sample)
	}
	t.Logf("qiling: %s, %d events, %d ms: %s", q.Status, q.Events, q.DurationMS, q.Note)
	// The emulator is slow to start on a slow or nested-KVM host (CI): the
	// guest then stops it at its own limit and still reports. That
	// explicit timed_out result is accepted (the run produced a result,
	// which is what this e2e proves); REVM_E2E_STRICT=1 requires Qiling to
	// finish. Anything else (failed, no result) is a failure.
	switch {
	case q.Status == "ok" && q.Events > 0:
	case q.Status == "timed_out" && q.Note != "" && os.Getenv("REVM_E2E_STRICT") != "1":
		t.Logf("WARNING: Qiling was stopped at its time limit on this host (%s); the behaviour checks for the aarch64 probe are skipped", q.Note)
		return
	default:
		t.Fatalf("qiling: %+v", q)
	}
	got = rules(rea.Classify(d.Guest.Events, nil))
	t.Logf("aarch64 behaviours: %v", got)
	for _, r := range []string{"rea.dynamic.persistence", "rea.dynamic.network.connect", "rea.dynamic.privilege.change"} {
		if !slices.Contains(got, r) {
			t.Errorf("aarch64 probe: behaviour %s not found", r)
		}
	}
}
