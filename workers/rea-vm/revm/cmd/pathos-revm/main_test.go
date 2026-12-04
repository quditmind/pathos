package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pathos-revm/proto"
)

func validConfig() RunConfig {
	return RunConfig{ArtifactSHA256: strings.Repeat("a", 64), ArtifactName: "svc", Tools: []string{"qiling", "strace", "bogus"}}
}

func TestNormalise(t *testing.T) {
	c := validConfig()
	if err := c.normalise(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Tools, []string{"strace", "qiling"}) || c.MemoryMB != 2048 || c.VCPUs != 1 || c.SampleSeconds != 60 {
		t.Fatalf("defaults: %+v", c)
	}
	c = validConfig()
	c.ArtifactName = "../../etc/passwd"
	_ = c.normalise()
	if c.ArtifactName != "sample.bin" {
		t.Fatalf("unsafe name kept: %q", c.ArtifactName)
	}
	c = validConfig()
	c.ArtifactSHA256 = "nothex"
	if c.normalise() == nil {
		t.Fatal("bad SHA-256 accepted")
	}
	// The per-job opt-in alone opens no network: the proxy must be set.
	c = validConfig()
	c.Egress = true
	_ = c.normalise()
	if c.Egress {
		t.Fatal("egress without a proxy kept")
	}
}

func TestQEMUArgsIsolation(t *testing.T) {
	c := validConfig()
	_ = c.normalise()
	args := qemuArgs(c, "/g/vmlinuz", "/g/rootfs.img", "/j/input.img", "/j/result.img")
	joined := strings.Join(args, " ")
	for _, want := range []string{"-accel kvm", "-nodefaults", "-no-user-config", "-no-reboot",
		"file=/g/rootfs.img,format=raw,if=none,readonly=on", "file=/j/input.img,format=raw,if=none,readonly=on",
		"spawn=deny", "obsolete=deny", "elevateprivileges=deny"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	for _, bad := range []string{"tcg", "-netdev", "-nic", "virtfs", "9p", "vhost", "vsock", "-fsdev", "-chardev socket", "-monitor"} {
		if strings.Contains(joined, bad) {
			t.Errorf("unexpected %q in %s", bad, joined)
		}
	}
	// The result disk is the only writable device.
	n := 0
	for _, a := range args {
		if strings.HasPrefix(a, "id=") && !strings.Contains(a, "readonly=on") {
			n++
			if !strings.Contains(a, "result.img") {
				t.Errorf("writable drive %s", a)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d writable drives", n)
	}
	// Egress: user networking restricted to the relay, never a host network.
	c.Egress, c.EgressProxy = true, "egress:3128"
	joined = strings.Join(qemuArgs(c, "k", "r", "i", "o"), " ")
	if !strings.Contains(joined, "restrict=on") || !strings.Contains(joined, "guestfwd=tcp:10.0.2.100:3128-cmd:"+selfPath+" relay egress:3128") {
		t.Fatalf("egress args: %s", joined)
	}
	if strings.Contains(joined, "hostfwd") || strings.Contains(joined, "tap") || strings.Contains(joined, "bridge") {
		t.Fatalf("egress opens more than the relay: %s", joined)
	}
}

func TestCheckKVMRefuses(t *testing.T) {
	err := checkKVM(filepath.Join(t.TempDir(), "kvm"))
	if err == nil || !strings.Contains(err.Error(), "never executed without a KVM virtual machine") {
		t.Fatalf("missing device: %v", err)
	}
	// A regular file is not KVM.
	p := filepath.Join(t.TempDir(), "kvm")
	_ = os.WriteFile(p, nil, 0o600)
	if err := checkKVM(p); err == nil {
		t.Fatal("a regular file passed the KVM check")
	}
}

func TestRunRefusesWithoutKVM(t *testing.T) {
	if _, err := os.Stat(kvmPath); err == nil {
		t.Skip("this machine has " + kvmPath + "; the refusal is covered by the e2e test")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "c.json")
	_ = os.WriteFile(cfg, []byte(`{"artifact_sha256":"`+strings.Repeat("a", 64)+`"}`), 0o600)
	art := filepath.Join(dir, "a")
	_ = os.WriteFile(art, []byte("x"), 0o600)
	if code := runCmd(cfg, art, filepath.Join(dir, "out"), dir); code != exitKVM {
		t.Fatalf("exit %d, want %d", code, exitKVM)
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); err == nil {
		t.Fatal("output written without KVM")
	}
}

func TestVersionLine(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"version":"3.1.0-1","kernel":{"file":"vmlinuz","sha256":"x","version":"6.12.120"},
		"rootfs":{"file":"rootfs.img","sha256":"y"},"tools":{"strace":"6.1","frida":"17.30.2","qiling":"1.4.6"}}`), 0o600)
	got := versionLine(dir)
	want := "pathos-revm dev; guest 3.1.0-1; strace 6.1; frida 17.30.2; qiling 1.4.6; kernel 6.12.120"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if !strings.HasSuffix(versionLine(t.TempDir()), "guest -") {
		t.Fatal("missing manifest not reported")
	}
}

// The launcher's deadline leaves the guest its whole budget (startup
// allowances included) plus the boot margin: a slow tool is ended by the
// guest, which still writes a result, not by the launcher.
func TestDeadlineCoversGuestBudget(t *testing.T) {
	c := RunConfig{SampleSeconds: 20, Tools: []string{proto.ToolStrace, proto.ToolFrida, proto.ToolQiling}}
	if b := c.guestBudget(); b != 15+(5+20+10)+(15+20+10)+(60+20+10) {
		t.Fatalf("guest budget %d", b)
	}
	if d := c.deadline(); d != bootMargin+185*time.Second {
		t.Fatalf("deadline %s", d)
	}
}

func TestConsoleLines(t *testing.T) {
	in := "\x1bc\x1b[?7l\x1b[2JSeaBIOS\r\nBooting\r\n\r\ngovernedcode-guest: qiling: start\r\n"
	got := consoleLines(in, 2)
	if len(got) != 2 || got[0] != "Booting" || got[1] != "governedcode-guest: qiling: start" {
		t.Fatalf("%q", got)
	}
}
