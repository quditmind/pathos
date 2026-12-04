// pathos-revm runs one dynamic analysis of an artifact in a throwaway
// KVM virtual machine (Governed Code 3.1 M11, reverse engineering, sandbox tier).
//
// It runs in the worker-rea-vm sandbox runner (a container with no network,
// a read-only root file system, no capabilities, its own UID and cgroup
// limits, and the /dev/kvm device), started by the sandbox runner for one
// job at a time. For every run it:
//
//   - refuses to start without a usable /dev/kvm (exit 3, GC-REA-1013):
//     the artifact never runs on the host, in the container or under
//     software emulation (TCG);
//   - checks the guest kernel and root file system against the SHA-256 in
//     the image's manifest (exit 4, GC-REA-1014);
//   - writes the input disk (configuration and artifact) and an empty,
//     fixed-size result disk in the job's temporary directory;
//   - boots QEMU (microvm machine, KVM, -nodefaults, no network device
//     unless the job opted in to egress, QEMU's own seccomp sandbox) with
//     the root file system attached read-only, the input disk read-only and
//     the result disk as the only writable device; there are no shared
//     directories;
//   - kills the VM at the deadline, reads the framed result (bounded,
//     checksummed, JSON) and writes governedcode.rea.dynamic/v1 to the output.
//
// The VM's files (input and result disks) live in the job directory, which
// the sandbox runner deletes after the run: nothing of one VM survives
// into the next.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"pathos-revm/proto"
)

// Version is set at build time.
var Version = "dev"

const (
	defaultGuestDir = "/opt/governedcode/revm/guest"
	qemuPath        = "/usr/bin/qemu-system-x86_64"
	kvmPath         = "/dev/kvm"
	selfPath        = "/opt/governedcode/revm/bin/pathos-revm"
	resultDiskSize  = 64 << 20
	// bootMargin covers QEMU start, the guest kernel's boot and the
	// result write after the guest's own budget (proto.GuestBudgetSeconds).
	bootMargin = 60 * time.Second
	// The egress relay's address inside the VM (QEMU user networking).
	guestProxy = "10.0.2.100:3128"
)

// Exit codes the worker maps to GC codes.
const (
	exitKVM      = 3 // GC-REA-1013
	exitImage    = 4 // GC-REA-1014
	exitVM       = 5 // GC-REA-1015
	exitUsage    = 2
	exitInternal = 1
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(versionLine(guestDir()))
	case "kvm-check":
		if err := checkKVM(kvmPath); err != nil {
			fmt.Fprintln(os.Stderr, "GC-REA-1013: "+err.Error())
			os.Exit(exitKVM)
		}
		fmt.Println("kvm ok")
	case "run":
		if len(os.Args) != 6 {
			usage()
		}
		os.Exit(runCmd(os.Args[2], os.Args[3], os.Args[4], os.Args[5]))
	case "relay":
		if len(os.Args) != 3 {
			usage()
		}
		if err := relay(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "relay:", err)
			os.Exit(exitInternal)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pathos-revm version | kvm-check | run CONFIG ARTIFACT OUTPUT TMPDIR | relay HOST:PORT")
	os.Exit(exitUsage)
}

func guestDir() string {
	if d := os.Getenv("GOVERNED_CODE_REVM_GUEST_DIR"); d != "" {
		return d
	}
	return defaultGuestDir
}

// Manifest describes the guest image (written at image build time).
type Manifest struct {
	Version string `json:"version"`
	Kernel  struct {
		File    string `json:"file"`
		SHA256  string `json:"sha256"`
		Version string `json:"version"`
	} `json:"kernel"`
	Rootfs struct {
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"rootfs"`
	Tools map[string]string `json:"tools"`
}

func loadManifest(dir string) (Manifest, error) {
	var m Manifest
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- the image's guest directory
	if err != nil {
		return m, fmt.Errorf("guest image manifest: %w", err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("guest image manifest: %w", err)
	}
	if m.Kernel.File == "" || m.Rootfs.File == "" || strings.Contains(m.Kernel.File+m.Rootfs.File, "/") {
		return m, errors.New("guest image manifest: invalid file names")
	}
	return m, nil
}

// versionLine is advertised by the worker: "pathos-revm 3.1.0; guest
// 3.1.0-1; strace 6.1; frida 17.30.2; qiling 1.4.6; kernel 6.12.120".
func versionLine(dir string) string {
	parts := []string{"pathos-revm " + Version}
	m, err := loadManifest(dir)
	if err != nil {
		return strings.Join(append(parts, "guest -"), "; ")
	}
	parts = append(parts, "guest "+m.Version)
	for _, t := range proto.Tools {
		v := m.Tools[t]
		if v == "" {
			v = "-"
		}
		parts = append(parts, t+" "+v)
	}
	// The kernel last: the worker's 100-character limit drops it first.
	parts = append(parts, "kernel "+m.Kernel.Version)
	return strings.Join(parts, "; ")
}

// KVM_GET_API_VERSION; the stable KVM API is version 12.
const kvmGetAPIVersion = 0xAE00

func checkKVM(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return errors.New("KVM is not available: " + path + " does not exist in the sandbox runner (pass the device to the container; the host needs hardware virtualisation). The artifact is never executed without a KVM virtual machine")
		}
		return fmt.Errorf("KVM is not available: cannot open %s (%v; the runner's user needs the kvm group). The artifact is never executed without a KVM virtual machine", path, err)
	}
	defer syscall.Close(fd)
	v, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), kvmGetAPIVersion, 0)
	if e != 0 || v != 12 {
		return fmt.Errorf("KVM is not usable: KVM_GET_API_VERSION returned %d (%v)", v, e)
	}
	return nil
}

// RunConfig is the job configuration written by the worker.
type RunConfig struct {
	ArtifactSHA256 string   `json:"artifact_sha256"`
	ArtifactName   string   `json:"artifact_name"`
	MemoryMB       int      `json:"memory_mb"`
	VCPUs          int      `json:"vcpus"`
	SampleSeconds  int      `json:"sample_seconds"`
	Tools          []string `json:"tools"`
	MaxEvents      int      `json:"max_events"`
	// Egress: the job opted in (recorded and audited by the API) and the
	// operator configured the proxy (EgressProxy, host:port reachable from
	// the runner). Both are needed; otherwise the VM has no network device.
	Egress      bool   `json:"egress"`
	EgressProxy string `json:"egress_proxy,omitempty"`
}

var (
	shaRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)
	proxyRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$`)
)

func (c *RunConfig) normalise() error {
	if !shaRe.MatchString(c.ArtifactSHA256) {
		return errors.New("artifact_sha256 must be a lowercase hex SHA-256")
	}
	if !nameRe.MatchString(c.ArtifactName) || strings.HasPrefix(c.ArtifactName, ".") {
		c.ArtifactName = "sample.bin"
	}
	if c.MemoryMB < 256 || c.MemoryMB > 8192 {
		c.MemoryMB = 2048
	}
	if c.VCPUs < 1 || c.VCPUs > 4 {
		c.VCPUs = 1
	}
	if c.SampleSeconds < 5 || c.SampleSeconds > 1800 {
		c.SampleSeconds = 60
	}
	if c.MaxEvents <= 0 || c.MaxEvents > 50000 {
		c.MaxEvents = 20000
	}
	var tools []string
	for _, t := range proto.Tools {
		for _, w := range c.Tools {
			if w == t {
				tools = append(tools, t)
				break
			}
		}
	}
	if len(tools) == 0 {
		tools = []string{proto.ToolStrace}
	}
	c.Tools = tools
	if c.Egress && !proxyRe.MatchString(c.EgressProxy) {
		// The opt-in alone opens nothing: without an operator-configured
		// proxy the VM stays without a network device.
		c.Egress, c.EgressProxy = false, ""
	}
	return nil
}

// guestBudget is the guest's own run time (it writes a partial result at
// its end); deadline the VM's whole wall time: boot, the guest's budget,
// writing the result. The guest enforces its budget itself, so the
// launcher's deadline only ends a guest that stopped working.
func (c RunConfig) guestBudget() int {
	return proto.GuestBudgetSeconds(c.SampleSeconds, c.Tools)
}

func (c RunConfig) deadline() time.Duration {
	return bootMargin + time.Duration(c.guestBudget())*time.Second
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- image files and the job's artifact
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fail(code int, diag, msg string) int {
	fmt.Fprintln(os.Stderr, diag+": "+msg)
	return code
}

func runCmd(cfgPath, artifact, output, tmp string) int {
	raw, err := os.ReadFile(cfgPath) // #nosec G304 G703 -- the job's configuration
	if err != nil {
		return fail(exitUsage, "GC-REA-1015", "configuration: "+err.Error())
	}
	var cfg RunConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fail(exitUsage, "GC-REA-1015", "configuration: "+err.Error())
	}
	if err := cfg.normalise(); err != nil {
		return fail(exitUsage, "GC-REA-1015", err.Error())
	}
	// 1. KVM or nothing.
	if err := checkKVM(kvmPath); err != nil {
		return fail(exitKVM, "GC-REA-1013", err.Error())
	}
	// 2. The guest image as built.
	dir := guestDir()
	m, err := loadManifest(dir)
	if err != nil {
		return fail(exitImage, "GC-REA-1014", err.Error())
	}
	kernel, rootfs := filepath.Join(dir, m.Kernel.File), filepath.Join(dir, m.Rootfs.File)
	ksum, err := fileSHA256(kernel)
	if err != nil || ksum != m.Kernel.SHA256 {
		return fail(exitImage, "GC-REA-1014", "the guest kernel does not match the image manifest")
	}
	rsum, err := fileSHA256(rootfs)
	if err != nil || rsum != m.Rootfs.SHA256 {
		return fail(exitImage, "GC-REA-1014", "the guest root file system does not match the image manifest")
	}
	// 3. The artifact the worker verified.
	st, err := os.Stat(artifact) // #nosec G703 -- the job's artifact path (argument from the sandbox runner)
	if err != nil || !st.Mode().IsRegular() {
		return fail(exitUsage, "GC-REA-1015", "the artifact is not available")
	}
	asum, err := fileSHA256(artifact)
	if err != nil || asum != cfg.ArtifactSHA256 {
		return fail(exitUsage, "GC-REA-1015", "the artifact does not match its SHA-256")
	}
	vmDir, err := os.MkdirTemp(tmp, "vm-")
	if err != nil {
		return fail(exitInternal, "GC-REA-1015", err.Error())
	}
	defer os.RemoveAll(vmDir)
	inPath, resPath := filepath.Join(vmDir, "input.img"), filepath.Join(vmDir, "result.img")
	if err := writeInputDisk(inPath, artifact, st.Size(), cfg); err != nil {
		return fail(exitInternal, "GC-REA-1015", "input disk: "+err.Error())
	}
	if err := createResultDisk(resPath); err != nil {
		return fail(exitInternal, "GC-REA-1015", "result disk: "+err.Error())
	}
	doc := proto.Doc{Schema: proto.Schema, ArtifactSHA256: cfg.ArtifactSHA256, VM: proto.VM{Accel: "kvm", MemoryMB: cfg.MemoryMB,
		VCPUs: cfg.VCPUs, Network: "none", ImageVersion: m.Version, KernelSHA256: ksum, RootfsSHA256: rsum, QEMU: qemuVersion()}}
	if cfg.Egress {
		doc.VM.Network = "egress-proxy"
	}
	args := qemuArgs(cfg, kernel, rootfs, inPath, resPath)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.deadline())
	defer cancel()
	cmd := exec.CommandContext(ctx, qemuPath, args...) // #nosec G204 -- fixed binary, arguments built here
	cmd.WaitDelay = 5 * time.Second
	var console ring
	cmd.Stdout, cmd.Stderr = &console, &console
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	start := time.Now()
	err = cmd.Run()
	doc.VM.DurationMS = time.Since(start).Milliseconds()
	doc.VM.ConsoleTail = console.String()
	switch {
	case ctx.Err() != nil:
		doc.VM.Exit = "timeout"
	case err != nil:
		doc.VM.Exit = "error"
	default:
		doc.VM.Exit = "poweroff"
	}
	f, err := os.Open(resPath) // #nosec G304 G703 -- the job's result disk
	if err != nil {
		return fail(exitInternal, "GC-REA-1015", err.Error())
	}
	payload, rerr := proto.DecodeResult(f, resultDiskSize)
	_ = f.Close()
	if rerr == nil {
		var g proto.GuestDoc
		if err := json.Unmarshal(payload, &g); err != nil {
			rerr = err
		} else {
			doc.Guest = &g
		}
	}
	if rerr != nil {
		doc.GuestError = rerr.Error()
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return fail(exitInternal, "GC-REA-1015", err.Error())
	}
	if err := os.WriteFile(output, out, 0o600); err != nil { // #nosec G703 -- the job's output path (argument from the sandbox runner)
		return fail(exitInternal, "GC-REA-1015", err.Error())
	}
	fmt.Fprintf(os.Stderr, "pathos-revm: VM %s after %d ms (guest image %s)\n", doc.VM.Exit, doc.VM.DurationMS, m.Version)
	if doc.Guest == nil {
		// The console's last lines show where the guest stopped (the job
		// log keeps them; the GC line stays last).
		for _, l := range consoleLines(doc.VM.ConsoleTail, 25) {
			fmt.Fprintln(os.Stderr, "pathos-revm: console: "+l)
		}
		return fail(exitVM, "GC-REA-1015", "the VM produced no result ("+doc.VM.Exit+"): "+doc.GuestError)
	}
	return 0
}

func writeInputDisk(path, artifact string, size int64, cfg RunConfig) error {
	in, err := os.Open(artifact) // #nosec G304 G703 -- the job's artifact
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 G703 -- in the job's VM directory
	if err != nil {
		return err
	}
	var sum [32]byte
	b, _ := hex.DecodeString(cfg.ArtifactSHA256)
	copy(sum[:], b)
	gc := proto.GuestConfig{ArtifactName: cfg.ArtifactName, SampleSeconds: cfg.SampleSeconds, BudgetSeconds: cfg.guestBudget(),
		Tools: cfg.Tools, MaxEvents: cfg.MaxEvents, Egress: cfg.Egress}
	if cfg.Egress {
		gc.EgressProxy = guestProxy
	}
	if err := proto.WriteInput(out, gc, in, size, sum); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func createResultDisk(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 G703 -- in the job's VM directory
	if err != nil {
		return err
	}
	if err := f.Truncate(resultDiskSize); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// qemuArgs builds the VM: microvm, KVM only (never TCG), no default
// devices, no network device unless the job opted in to egress, the
// serial console on stdio, three virtio block devices identified by
// serial, QEMU's seccomp sandbox.
func qemuArgs(cfg RunConfig, kernel, rootfs, input, result string) []string {
	spawn := "deny"
	if cfg.Egress {
		// guestfwd starts the relay per connection.
		spawn = "allow"
	}
	args := []string{
		"-M", "microvm,pit=off,pic=off,rtc=on,isa-serial=on",
		"-accel", "kvm",
		"-cpu", "host",
		"-m", strconv.Itoa(cfg.MemoryMB),
		"-smp", strconv.Itoa(cfg.VCPUs),
		"-nodefaults", "-no-user-config", "-nographic", "-no-reboot",
		"-serial", "stdio",
		"-kernel", kernel,
		"-append", "console=ttyS0 root=/dev/vda ro rootfstype=ext4 init=/sbin/governedcode-guest panic=-1 reboot=t quiet loglevel=4 rootwait",
		"-drive", "id=root,file=" + rootfs + ",format=raw,if=none,readonly=on",
		"-device", "virtio-blk-device,drive=root,serial=" + proto.SerialRoot,
		"-drive", "id=input,file=" + input + ",format=raw,if=none,readonly=on",
		"-device", "virtio-blk-device,drive=input,serial=" + proto.SerialInput,
		"-drive", "id=result,file=" + result + ",format=raw,if=none",
		"-device", "virtio-blk-device,drive=result,serial=" + proto.SerialResult,
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=" + spawn + ",resourcecontrol=deny",
	}
	if cfg.Egress {
		host, port, _ := net.SplitHostPort(guestProxy)
		args = append(args,
			"-netdev", "user,id=n0,restrict=on,ipv6=off,guestfwd=tcp:"+host+":"+port+"-cmd:"+selfPath+" relay "+cfg.EgressProxy,
			"-device", "virtio-net-device,netdev=n0")
	}
	return args
}

func qemuVersion() string {
	out, err := exec.Command(qemuPath, "--version").Output() // #nosec G204 -- fixed binary
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(strings.TrimPrefix(line, "QEMU emulator version "))
}

// consoleLines returns the last n non-empty console lines, without
// terminal control sequences.
func consoleLines(s string, n int) []string {
	var out []string
	for _, l := range strings.Split(ansiRe.ReplaceAllString(s, ""), "\n") {
		l = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 0x20 && r != '\t' {
				return -1
			}
			return r
		}, l))
		if l != "" {
			out = append(out, l)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

var ansiRe = regexp.MustCompile(`\x1b(\[[0-9;?]*[A-Za-z]|c)`)

// ring keeps the last 8 KiB written (the VM console).
type ring struct {
	mu sync.Mutex
	b  []byte
}

func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.b = append(r.b, p...)
	if len(r.b) > 8<<10 {
		r.b = r.b[len(r.b)-8<<10:]
	}
	return len(p), nil
}

func (r *ring) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.ToValidUTF8(string(r.b), "?")
}

// relay connects QEMU's guestfwd (stdin/stdout) to the egress proxy.
func relay(addr string) error {
	if !proxyRe.MatchString(addr) {
		return errors.New("invalid proxy address")
	}
	c, err := net.DialTimeout("tcp", addr, 10*time.Second) // #nosec G704 -- the operator's egress proxy (GOVERNED_CODE_REVM_EGRESS_PROXY), host:port checked above
	if err != nil {
		return err
	}
	defer c.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c, os.Stdin); done <- struct{}{} }()
	go func() { _, _ = io.Copy(os.Stdout, c); done <- struct{}{} }()
	<-done
	return nil
}
