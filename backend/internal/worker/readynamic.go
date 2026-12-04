package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Reverse engineering, sandbox tier (Governed Code 3.1 M11, ADR-014). The
// worker-rea-vm family image contains pathos-revm, which executes a build
// artifact inside a throwaway KVM virtual machine (QEMU microvm, fresh from
// the image's read-only guest image for every run, no network device by
// default) and traces it with strace, Frida and Qiling. pathos-revm never
// runs in the worker container: it runs only in the sandbox runner, the
// container that has the /dev/kvm device (no network, its own UID,
// read-only, no capabilities, its own limits). Without KVM it refuses
// (GC-REA-1013): the artifact is never executed on the host, in a
// container or under software emulation.

// REVMBinary is pathos-revm in the worker-rea-vm image.
const REVMBinary = "/opt/governedcode/revm/bin/pathos-revm"

// REVMKey is the catalog key of the dynamic analysis (scanners.GovernedCodeREVM).
const REVMKey = "pathos-revm"

// JobKindREADynamic marks dynamic analyses (trigger "rea_dynamic").
const JobKindREADynamic = "rea_dynamic"

// FamilyREAVM is the worker family of the sandbox tier.
const FamilyREAVM = "rea-vm"

// REVMEgressProxyEnv names the operator's proxy (host:port reachable from
// the sandbox runner) that a VM may reach when a job opted in to egress.
// Unset: no VM ever gets a network device.
const REVMEgressProxyEnv = "GOVERNED_CODE_REVM_EGRESS_PROXY"

// REVMTools are the dynamic-analysis tools pathos-revm knows.
var REVMTools = []string{"strace", "frida", "qiling"}

var shaHexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Exit codes of pathos-revm run.
const (
	revmExitKVM   = 3
	revmExitImage = 4
	revmExitVM    = 5
)

// REVMConfig is the per-analysis configuration sent with the lease (the
// organization's sandbox-tier settings and the job's egress opt-in).
type REVMConfig struct {
	Tools         []string `json:"tools"`
	MemoryMB      int      `json:"memory_mb"`
	VCPUs         int      `json:"vcpus"`
	SampleSeconds int      `json:"sample_seconds"`
	MaxEvents     int      `json:"max_events"`
	Egress        bool     `json:"egress"`
}

func (c *REVMConfig) normalise() {
	var tools []string
	for _, t := range REVMTools {
		if slices.Contains(c.Tools, t) {
			tools = append(tools, t)
		}
	}
	if len(tools) == 0 {
		tools = []string{"strace"}
	}
	c.Tools = tools
	if c.MemoryMB < 256 || c.MemoryMB > 8192 {
		c.MemoryMB = 2048
	}
	if c.VCPUs < 1 || c.VCPUs > 4 {
		c.VCPUs = 1
	}
	if c.SampleSeconds < 10 || c.SampleSeconds > 1800 {
		c.SampleSeconds = 60
	}
	if c.MaxEvents <= 0 || c.MaxEvents > 50000 {
		c.MaxEvents = 20000
	}
}

// revmStartupSeconds mirrors proto.StartupSeconds of pathos-revm (its own
// Go module, workers/rea-vm/revm): each tool's startup allowance before the
// sample's time limit starts; 10 s teardown per tool and 15 s guest setup.
func revmStartupSeconds(tool string) int {
	switch tool {
	case "qiling":
		return 60
	case "frida":
		return 15
	default:
		return 5
	}
}

// vmTimeout bounds the sandbox run: pathos-revm's own VM deadline (60 s
// for boot and the result plus the guest's budget: setup and, per tool,
// startup allowance, the sample's time limit and teardown) plus the image
// check and teardown in the runner.
func (c REVMConfig) vmTimeout() time.Duration {
	n := 15
	for _, t := range c.Tools {
		n += revmStartupSeconds(t) + c.SampleSeconds + 10
	}
	return 3*time.Minute + time.Duration(n)*time.Second
}

type revmTool struct {
	sandbox     *Sandbox
	egressProxy string
}

// Version advertises pathos-revm with the guest image and, checked in the
// sandbox runner (the only container with /dev/kvm), whether KVM is usable:
// "pathos-revm 3.1.0; kvm yes; guest 3.1.0-1; strace 6.1; frida 17.30.2;
// qiling 1.4.6; kernel 6.12.120". The API refuses to queue a dynamic analysis
// unless the line says "kvm yes" (GC-REA-1013).
func (t revmTool) Version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, REVMBinary, "version")
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	kvm := "kvm no-runner"
	if t.sandbox != nil {
		res, err := t.sandbox.RunUntrusted(ctx, UntrustedJob{Command: REVMBinary, Args: []string{"kvm-check"}, Timeout: 30 * time.Second, Dir: "tmp"})
		switch {
		case err != nil:
			kvm = "kvm unknown"
		case res.ExitCode == 0:
			kvm = "kvm yes"
		default:
			kvm = "kvm no"
		}
	}
	return revmVersionLine(string(out), kvm), nil
}

// revmVersionLine puts the KVM state second, so that the 100-character
// limit drops the kernel version (last) before tools or the KVM state.
func revmVersionLine(out, kvm string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	first, rest, _ := strings.Cut(line, ";")
	return compactREAVersion(strings.TrimSpace(first) + "; " + kvm + ";" + rest)
}

func (t revmTool) Run(ctx context.Context, in RunInput) (string, error) {
	tg := in.Target
	if tg == nil || (tg.Kind != "artifact" && tg.Kind != "mobile-app") {
		return "dynamic analysis runs uploaded build artifacts only", nil
	}
	if t.sandbox == nil {
		// Never execute an artifact in the worker container.
		return "", errors.New("dynamic analysis needs the KVM sandbox runner (" + SandboxDirEnv + ", worker-rea-vm-sandbox); the artifact was not executed")
	}
	if in.TargetFile == "" || !shaHexRe.MatchString(tg.SHA256) {
		return "", errors.New("the artifact file is not available")
	}
	st, err := os.Stat(in.TargetFile)
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("the artifact file is not available")
	}
	var cfg REVMConfig
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return "", fmt.Errorf("invalid analysis configuration: %w", err)
		}
	}
	cfg.normalise()
	stage, err := os.MkdirTemp(filepath.Dir(in.Out), "revm-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	name := reaInputName(tg.FileName)
	if err := os.MkdirAll(filepath.Join(stage, "input"), 0o700); err != nil {
		return "", err
	}
	if err := copyFile(in.TargetFile, filepath.Join(stage, "input", name)); err != nil {
		return "", err
	}
	run := map[string]any{"artifact_sha256": strings.ToLower(tg.SHA256), "artifact_name": name, "memory_mb": cfg.MemoryMB,
		"vcpus": cfg.VCPUs, "sample_seconds": cfg.SampleSeconds, "tools": cfg.Tools, "max_events": cfg.MaxEvents}
	if cfg.Egress && t.egressProxy != "" {
		// Both locks: the job's audited opt-in and the operator's proxy.
		run["egress"], run["egress_proxy"] = true, t.egressProxy
	}
	raw, _ := json.Marshal(run)
	if err := os.WriteFile(filepath.Join(stage, "config.json"), raw, 0o600); err != nil {
		return "", err
	}
	timeout := cfg.vmTimeout()
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < timeout {
		timeout = time.Until(dl)
	}
	if timeout <= 0 {
		return "", context.DeadlineExceeded
	}
	res, err := t.sandbox.RunUntrusted(ctx, UntrustedJob{Source: stage, Command: REVMBinary,
		Args:    []string{"run", "{source}/config.json", "{source}/input/" + name, "{output}", "{tmp}"},
		Timeout: timeout, Output: in.Out, Dir: "tmp", MaxOutputBytes: 64 << 20})
	if err != nil {
		return "", err
	}
	if c := collectorFrom(ctx); c != nil {
		w := c.writer()
		_, _ = w.Write(res.Log)
		w.close()
	}
	return "", revmOutcome(res, timeout)
}

// revmOutcome maps the sandbox result to an error the API reads the GC
// code from (pathos-revm prints "GC-REA-…: reason" on stderr).
func revmOutcome(res UntrustedResult, timeout time.Duration) error {
	last := lastLogLine(res.Log)
	switch {
	case res.TimedOut:
		return fmt.Errorf("GC-REA-1004: the VM run timed out in the sandbox after %s", timeout.Round(time.Second))
	case res.Signal != "":
		return fmt.Errorf("GC-REA-1015: pathos-revm was killed by %s in the sandbox runner (memory limit?): %s", res.Signal, last)
	case res.ExitCode == revmExitKVM:
		return errors.New(ensurePTH(last, "GC-REA-1013", "KVM is not available in the sandbox runner; the artifact was not executed"))
	case res.ExitCode == revmExitImage:
		return errors.New(ensurePTH(last, "GC-REA-1014", "the guest image failed its integrity check"))
	case res.ExitCode == revmExitVM:
		return errors.New(ensurePTH(last, "GC-REA-1015", "the VM produced no result"))
	case res.ExitCode != 0:
		return fmt.Errorf("GC-REA-1015: pathos-revm exited with %d: %s", res.ExitCode, last)
	case !res.OutputWritten:
		return errors.New("GC-REA-1015: pathos-revm wrote no analysis document")
	}
	return nil
}

func ensurePTH(line, code, fallback string) string {
	if i := strings.Index(line, code+":"); i >= 0 {
		return line[i:]
	}
	if line == "" {
		return code + ": " + fallback
	}
	return code + ": " + fallback + " (" + line + ")"
}
