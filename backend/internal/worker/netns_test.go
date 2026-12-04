package worker

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain lets the test binary act as the netns helper, like
// cmd/governedcode-worker does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "__governedcode-netns-") {
		RunNetnsHelper(os.Args[1:])
	}
	os.Exit(m.Run())
}

func withNetIsolation(t *testing.T, iso netIsolation) {
	t.Helper()
	old := currentNetIsolation()
	setNetIsolation(iso)
	t.Cleanup(func() { setNetIsolation(old) })
}

func TestIsolateCommandModes(t *testing.T) {
	ctx := context.Background()
	newCmd := func() *exec.Cmd { return exec.Command("/bin/true", "a") }

	// Tools that may use the network are never touched.
	withNetIsolation(t, netIsolation{configured: true, mode: "required"})
	c := newCmd()
	if err := isolateCommand(ctx, c); err != nil || c.Path != "/bin/true" {
		t.Fatalf("network tool changed: %v %v", c.Args, err)
	}
	// Required but unavailable: refused with GC-WORK-1008.
	withNetIsolation(t, netIsolation{configured: true, mode: "required", reason: "seccomp"})
	err := isolateCommand(withoutNetwork(ctx), newCmd())
	if err == nil || !strings.Contains(err.Error(), "GC-WORK-1008") || !strings.Contains(err.Error(), "seccomp") {
		t.Fatalf("required isolation without namespaces: %v", err)
	}
	// Off: run like before (no isolation).
	withNetIsolation(t, netIsolation{configured: true, mode: "off"})
	c = newCmd()
	if err := isolateCommand(withoutNetwork(ctx), c); err != nil || c.Path != "/bin/true" {
		t.Fatalf("off: %v %v", c.Args, err)
	}
	// Available: through the helper, with the resolved tool path.
	withNetIsolation(t, netIsolation{configured: true, mode: "required", available: true, self: "/usr/local/bin/governedcode-worker"})
	c = newCmd()
	if err := isolateCommand(withoutNetwork(ctx), c); err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/local/bin/governedcode-worker", NetnsExecArg, "/bin/true", "/bin/true", "a"}
	if c.Path != want[0] || strings.Join(c.Args, " ") != strings.Join(want, " ") {
		t.Fatalf("args %q, want %q", c.Args, want)
	}
}

// A network: none manifest tool is refused, not run with network, when
// isolation is required and unavailable.
func TestNetworkNoneToolRefusedWithoutIsolation(t *testing.T) {
	withNetIsolation(t, netIsolation{configured: true, mode: "required", reason: "test"})
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	tool := pluginTool{def: PluginDef{Name: "nonet", Command: "/bin/sh", Args: []string{"-c", "touch " + marker}, Network: "none",
		Targets: []string{"repository"}, Output: "file"}, cacheDir: dir}
	_, err := tool.Run(context.Background(), RunInput{Src: dir, Out: filepath.Join(dir, "out")})
	if err == nil || !strings.Contains(err.Error(), "GC-WORK-1008") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the tool ran without network isolation")
	}
}

func TestPluginNetworkDefaultsToNone(t *testing.T) {
	d := PluginDef{Name: "x", Command: "/bin/true", Category: "sast", Output: "file", Args: []string{"{source}", "{output}"}, Parser: "sarif"}
	if err := d.validateSpec(); err != nil {
		t.Skipf("minimal manifest not valid here: %v", err)
	}
	if d.Network != "none" {
		t.Fatalf("network = %q, want none", d.Network)
	}
}

// End to end (needs unprivileged user namespaces; skipped otherwise): a
// network: none tool sees only loopback and cannot connect to a listener
// that the worker can reach.
func TestNetnsIsolationEndToEnd(t *testing.T) {
	old := currentNetIsolation()
	t.Cleanup(func() { setNetIsolation(old) })
	t.Setenv(NetIsolationEnv, "required")
	ConfigureNetIsolation(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	iso := currentNetIsolation()
	if !iso.available {
		t.Skipf("user and network namespaces unavailable here: %s", iso.reason)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("reached"))
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx := withoutNetwork(context.Background())
	var buf strings.Builder
	if _, err := commandTo(ctx, &buf, nil, []int{0}, "/bin/sh", "-c", "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '"); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != "lo" {
		t.Fatalf("interfaces in the tool's namespace: %q", buf.String())
	}
	// The worker's own loopback listener is not reachable from the tool.
	probe := "exec 3<>/dev/tcp/127.0.0.1/" + port + " && cat <&3"
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available for the connect probe")
	}
	buf.Reset()
	_, err = commandTo(ctx, &buf, nil, []int{0}, "bash", "-c", probe)
	if err == nil || strings.Contains(buf.String(), "reached") {
		t.Fatalf("tool reached the worker's listener: %q %v", buf.String(), err)
	}
	// Without isolation the same probe connects (the test is meaningful).
	buf.Reset()
	if _, err := commandTo(context.Background(), &buf, nil, []int{0}, "bash", "-c", probe); err != nil || !strings.Contains(buf.String(), "reached") {
		t.Fatalf("control probe: %q %v", buf.String(), err)
	}
	// Exit codes pass through the helper.
	if _, err := command(ctx, nil, []int{3}, "/bin/sh", "-c", "exit 3"); err != nil {
		t.Fatalf("exit code: %v", err)
	}
}
