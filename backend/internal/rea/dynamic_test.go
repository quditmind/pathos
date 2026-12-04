package rea

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const dynSHA = "85aeabbea9a93b68d8b25ed083bad9e51a88156b062f232e3cbf551eadbb1daf"

func dynDocJSON(t *testing.T, accel string, events []map[string]any) []byte {
	t.Helper()
	d := map[string]any{
		"schema": DynamicSchema, "artifact_sha256": dynSHA,
		"vm": map[string]any{"accel": accel, "memory_mb": 2048, "vcpus": 1, "exit": "poweroff", "network": "none",
			"image_version": "3.1.0-1", "kernel_sha256": strings.Repeat("b", 64), "rootfs_sha256": "not-a-sha"},
		"guest": map[string]any{"schema": dynamicGuestSchema, "artifact_sha256": dynSHA, "image_version": "3.1.0-1",
			"sample": map[string]any{"format": "elf", "arch": "x86_64", "linkage": "dynamic"},
			"runs":   []map[string]any{{"tool": "strace", "status": "ok", "events": len(events)}, {"tool": "evil", "status": "ok"}},
			"events": events},
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseDynamicDocRefusesNonKVM(t *testing.T) {
	for _, accel := range []string{"tcg", "", "KVM"} {
		if _, err := ParseDynamicDoc(dynDocJSON(t, accel, nil), dynSHA); err == nil {
			t.Errorf("accel %q accepted", accel)
		}
	}
	if _, err := ParseDynamicDoc(dynDocJSON(t, "kvm", nil), strings.Repeat("0", 64)); err == nil {
		t.Error("another artifact's document accepted")
	}
	if _, err := ParseDynamicDoc([]byte(`{"schema":"x"}`), dynSHA); err == nil {
		t.Error("wrong schema accepted")
	}
}

func TestParseDynamicDocSanitises(t *testing.T) {
	evs := []map[string]any{
		{"seq": 99, "tool": "strace", "pid": 7, "name": "openat", "path": "/etc/cron.d/x\x1b[31m", "flags": "O_WRONLY|O_CREAT"},
		{"tool": "strace", "name": "Bad Name; DROP", "path": "/x"},
		{"tool": "nope", "name": "openat"},
		{"tool": "strace", "name": "connect", "family": "AF_INET", "addr": "192.0.2.1:443", "errno": "ENETUNREACH", "ret": "-1 with spaces"},
	}
	d, err := ParseDynamicDoc(dynDocJSON(t, "kvm", evs), dynSHA)
	if err != nil {
		t.Fatal(err)
	}
	g := d.Guest
	if len(g.Events) != 2 || g.Events[0].Seq != 1 || g.Events[1].Seq != 2 {
		t.Fatalf("events not filtered and renumbered: %+v", g.Events)
	}
	if strings.ContainsRune(g.Events[0].Path, 0x1b) {
		t.Errorf("control characters kept: %q", g.Events[0].Path)
	}
	if g.Events[1].Ret != "" {
		t.Errorf("free text accepted in a short field: %q", g.Events[1].Ret)
	}
	if len(g.Runs) != 1 || d.VM.RootfsSHA256 != "" || d.VM.KernelSHA256 == "" {
		t.Errorf("runs or vm not sanitised: %+v %+v", g.Runs, d.VM)
	}
}

func ev(seq int, name string, kv ...string) DynEvent {
	e := DynEvent{Seq: seq, Tool: "strace", PID: 100, Name: name}
	for i := 0; i+1 < len(kv); i += 2 {
		switch kv[i] {
		case "path":
			e.Path = kv[i+1]
		case "path2":
			e.Path2 = kv[i+1]
		case "flags":
			e.Flags = kv[i+1]
		case "family":
			e.Family = kv[i+1]
		case "addr":
			e.Addr = kv[i+1]
		case "errno":
			e.Errno = kv[i+1]
		}
	}
	return e
}

func TestClassifyBehaviours(t *testing.T) {
	events := []DynEvent{
		ev(1, "execve", "path", "/work/sample"),
		ev(2, "openat", "path", "report.txt", "flags", "O_WRONLY|O_CREAT|O_TRUNC"),
		ev(3, "openat", "path", "/etc/ld.so.cache", "flags", "O_RDONLY|O_CLOEXEC"),
		ev(4, "openat", "path", "/tmp/probe", "flags", "O_WRONLY|O_CREAT"),
		ev(5, "openat", "path", "/etc/cron.d/job", "flags", "O_WRONLY|O_CREAT", "errno", "EACCES"),
		ev(6, "openat", "path", "/home/sample/.bashrc", "flags", "O_WRONLY|O_APPEND"),
		ev(7, "openat", "path", "/dev/vdc", "flags", "O_RDWR", "errno", "ENOENT"),
		ev(8, "connect", "family", "AF_INET", "addr", "192.0.2.1:443", "errno", "ENETUNREACH"),
		ev(9, "connect", "family", "AF_INET", "addr", "127.0.0.1:8080"),
		ev(10, "setuid", "flags", "0", "errno", "EPERM"),
		ev(11, "ptrace", "flags", "PTRACE_TRACEME"),
		ev(12, "mount", "path", "/mnt", "errno", "EPERM"),
		ev(13, "execve", "path", "/bin/true"),
		ev(14, "openat", "path", "/var/lib/x", "flags", "O_WRONLY|O_CREAT"),
		ev(15, "openat", "path", "/dev/null", "flags", "O_WRONLY"),
	}
	st := &StaticFacts{AnalysisID: uuid.New(), Imports: map[string]int64{"connect": 0x1040, "setuid": 0x1050},
		Strings: map[string]int64{"192.0.2.1": 0x2000, "/etc/cron.d/job": 0x2100}}
	bs := Classify(events, st)
	got := map[string]BehaviourDraft{}
	for _, b := range bs {
		got[b.RuleID] = b
	}
	want := map[string]string{
		"rea.dynamic.persistence":        "high",
		"rea.dynamic.sandbox_tamper":     "high",
		"rea.dynamic.privilege.change":   "high", // setuid(0)
		"rea.dynamic.network.connect":    "medium",
		"rea.dynamic.anti_debug":         "medium",
		"rea.dynamic.file.write_outside": "medium",
		"rea.dynamic.file.write_tmp":     "info",
		"rea.dynamic.process.exec":       "info",
	}
	for id, sev := range want {
		b, ok := got[id]
		if !ok {
			t.Errorf("missing behaviour %s", id)
			continue
		}
		if b.Severity != sev {
			t.Errorf("%s severity %s, want %s", id, b.Severity, sev)
		}
		if len(b.Evidence) == 0 || b.Evidence[0].Evidence != "observed" || b.Evidence[0].Kind != "runtime" {
			t.Errorf("%s: first evidence must be observed runtime: %+v", id, b.Evidence)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected behaviours: %v", got)
	}
	if bs[0].Severity != "high" {
		t.Errorf("not sorted by severity: %s first", bs[0].Severity)
	}
	// The sample's own launch, reads, the work directory, loopback and
	// /dev/null are not behaviours.
	for _, i := range []int{0, 1, 2, 8, 14} {
		if events[i].Category != "" {
			t.Errorf("event %d classified as %s", events[i].Seq, events[i].Category)
		}
	}
	if p := got["rea.dynamic.persistence"]; len(p.Seqs) != 2 || !p.Static {
		t.Errorf("persistence: seqs %v static %v", p.Seqs, p.Static)
	}
	n := got["rea.dynamic.network.connect"]
	verified := 0
	for _, e := range n.Evidence {
		if e.Evidence == "verified" && e.Kind == "binary" && strings.HasPrefix(e.Ref, "0x") {
			verified++
		}
	}
	if verified != 2 || !n.Static {
		t.Errorf("network: want import and string verified evidence: %+v", n.Evidence)
	}
	if !strings.Contains(got["rea.dynamic.sandbox_tamper"].Description, "/dev/vdc") {
		t.Errorf("tamper description: %s", got["rea.dynamic.sandbox_tamper"].Description)
	}
	// Without static facts nothing is "verified".
	for _, b := range Classify(events, nil) {
		for _, e := range b.Evidence {
			if e.Evidence != "observed" {
				t.Errorf("%s: %s evidence without a static analysis", b.RuleID, e.Evidence)
			}
		}
	}
}

func TestStaticCandidates(t *testing.T) {
	events := []DynEvent{ev(1, "connect", "family", "AF_INET", "addr", "192.0.2.1:443"), ev(2, "openat", "path", "/etc/passwd")}
	events[0].Category = CatNetwork
	imports, strs := staticCandidates(events)
	if len(imports) == 0 {
		t.Error("no import candidates")
	}
	if len(strs) != 1 || strs[0] != "192.0.2.1" {
		t.Errorf("string candidates: %v", strs)
	}
}

func TestSandboxSettingsValidate(t *testing.T) {
	st := SandboxSettings{Tools: []string{"qiling", "strace"}, MemoryMB: 2048, VCPUs: 1, SampleSeconds: 60}
	if err := st.validate(); err != nil || strings.Join(st.Tools, ",") != "strace,qiling" {
		t.Errorf("valid settings: %v %v", err, st.Tools)
	}
	for _, bad := range []SandboxSettings{
		{Tools: []string{"gdb"}, MemoryMB: 2048, VCPUs: 1, SampleSeconds: 60},
		{Tools: nil, MemoryMB: 2048, VCPUs: 1, SampleSeconds: 60},
		{Tools: []string{"strace"}, MemoryMB: 128, VCPUs: 1, SampleSeconds: 60},
		{Tools: []string{"strace"}, MemoryMB: 2048, VCPUs: 8, SampleSeconds: 60},
		{Tools: []string{"strace"}, MemoryMB: 2048, VCPUs: 1, SampleSeconds: 5},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
