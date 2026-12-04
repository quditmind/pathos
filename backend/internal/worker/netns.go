package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Network isolation of tools that declare network: none.
//
// Manifest tools (family images and operator plugins) run as child
// processes of the worker. The worker container is on the scan network
// (egress proxy), the worker-api network (the API's worker listener) and
// the malware network (clamd); removing the proxy variables from a tool's
// environment does not stop it from opening connections there. A tool
// that declares network: none therefore runs in a network namespace of its
// own, created with an unprivileged user namespace: it has a loopback
// interface and nothing else, so it can reach no other host, container or
// service, whatever it does.
//
// Creating the namespaces needs no capability of the worker, but Docker's
// default seccomp profile forbids it to processes without CAP_SYS_ADMIN;
// docker-compose.yml runs the workers with deploy/security/seccomp-worker.json,
// which is Docker's default profile plus clone(2) with exactly
// CLONE_NEWUSER|CLONE_NEWNET (no mount, PID, IPC, UTS or cgroup namespace).
// The host must allow unprivileged user namespaces.
//
// GOVERNED_CODE_TOOL_NETWORK_ISOLATION:
//
//	required (default)  network: none tools run only in their own network
//	                    namespace; when one cannot be created they fail
//	                    with GC-WORK-1008 (they never run with network)
//	off                 network: none tools run like before 3.0.3: without
//	                    the proxy variables, but with the worker's networks
//
// What this does not do: it does not isolate the tool's file system
// access, processes or memory from the worker (same UID, same container;
// the worker itself is not dumpable, so the tool cannot read its
// credentials through /proc or ptrace). Tools that execute repository code
// run in the separate sandbox runner instead (sandbox.go).

// NetIsolationEnv selects the isolation mode (required or off).
const NetIsolationEnv = "GOVERNED_CODE_TOOL_NETWORK_ISOLATION"

// NetnsExecArg and netnsInnerArg are the hidden governedcode-worker subcommands
// that start a tool in its own network namespace (cmd/governedcode-worker).
const (
	NetnsExecArg  = "__governedcode-netns-exec"
	netnsInnerArg = "__governedcode-netns-inner"
	netnsProbe    = "--probe"
)

type netIsolation struct {
	configured bool
	mode       string // required, off
	available  bool
	reason     string
	self       string // path of the governedcode-worker binary
}

var (
	netIsoMu       sync.RWMutex
	netIsoConfigMu sync.Mutex
	netIso         = netIsolation{mode: "required"}
)

// netnsCtxKey marks a context whose commands must run without network.
type netnsCtxKey struct{}

// withoutNetwork returns ctx under which command/commandTo start tools in
// their own network namespace.
func withoutNetwork(ctx context.Context) context.Context {
	return context.WithValue(ctx, netnsCtxKey{}, true)
}

func noNetwork(ctx context.Context) bool {
	v, _ := ctx.Value(netnsCtxKey{}).(bool)
	return v
}

// ConfigureNetIsolation reads GOVERNED_CODE_TOOL_NETWORK_ISOLATION and probes
// whether network namespaces can be created. It logs the outcome; it
// never stops the worker (tools that need isolation fail on their own).
func ConfigureNetIsolation(ctx context.Context, log *slog.Logger) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(NetIsolationEnv)))
	switch mode {
	case "", "required", "enforce":
		mode = "required"
	case "off":
	default:
		log.Error("unknown "+NetIsolationEnv+"; using required", "value", mode, "error_code", "GC-WORK-1008")
		mode = "required"
	}
	iso := netIsolation{configured: true, mode: mode}
	if self, err := os.Executable(); err != nil {
		iso.reason = "cannot locate the governedcode-worker binary: " + err.Error()
	} else {
		iso.self = self
		if err := probeNetns(ctx, self); err != nil {
			iso.reason = err.Error()
		} else {
			iso.available = true
		}
	}
	setNetIsolation(iso)
	switch {
	case iso.available && mode == "required":
		log.Info("tool network isolation: enforced (network: none tools run in their own network namespace)")
	case iso.available:
		log.Warn("tool network isolation: off (" + NetIsolationEnv + "=off): network: none tools can reach the worker's networks")
	case mode == "required":
		log.Error("tool network isolation unavailable: tools that declare network: none will fail", "reason", iso.reason, "error_code", "GC-WORK-1008")
	default:
		log.Warn("tool network isolation: off ("+NetIsolationEnv+"=off) and unavailable: network: none tools can reach the worker's networks", "reason", iso.reason)
	}
}

func setNetIsolation(iso netIsolation) {
	netIsoMu.Lock()
	netIso = iso
	netIsoMu.Unlock()
}

func currentNetIsolation() netIsolation {
	netIsoMu.RLock()
	iso := netIso
	netIsoMu.RUnlock()
	if !iso.configured {
		// Entry points call ConfigureNetIsolation at start; anything else
		// (tests, embedders) probes on first use.
		netIsoConfigMu.Lock()
		defer netIsoConfigMu.Unlock()
		netIsoMu.RLock()
		iso = netIso
		netIsoMu.RUnlock()
		if !iso.configured {
			ConfigureNetIsolation(context.Background(), slog.Default())
			netIsoMu.RLock()
			iso = netIso
			netIsoMu.RUnlock()
		}
	}
	return iso
}

// errNoNetIsolation is returned for network: none tools when no network
// namespace can be created and isolation is required.
func errNoNetIsolation(reason string) error {
	return fmt.Errorf("GC-WORK-1008: this tool declares network: none, but the worker cannot run it in its own network namespace (%s); "+
		"it was not run. Run the worker with deploy/security/seccomp-worker.json (docker-compose.yml does) on a host that allows "+
		"unprivileged user namespaces, see docs/SECURITY.md", reason)
}

// isolateCommand rewrites cmd to start through the netns helper when ctx
// asks for no network. It returns an error when isolation is required but
// unavailable; with isolation off, cmd is left unchanged.
func isolateCommand(ctx context.Context, cmd *exec.Cmd) error {
	if !noNetwork(ctx) {
		return nil
	}
	iso := currentNetIsolation()
	if !iso.available {
		if iso.mode == "off" {
			return nil
		}
		reason := iso.reason
		if reason == "" {
			reason = "network isolation was not configured"
		}
		return errNoNetIsolation(reason)
	}
	if iso.mode == "off" {
		return nil
	}
	if cmd.Err != nil {
		return cmd.Err
	}
	argv := append([]string{iso.self, NetnsExecArg, cmd.Path}, cmd.Args...)
	cmd.Path = iso.self
	cmd.Args = argv
	return nil
}

// probeNetns starts the helper chain once and checks that the inner
// process sees only loopback interfaces.
func probeNetns(ctx context.Context, self string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// #nosec G204 -- self is the worker's own binary
	cmd := exec.CommandContext(ctx, self, NetnsExecArg, netnsProbe)
	cmd.Env = baseEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(lastLine(msg))
	}
	if !strings.Contains(string(out), "netns ok") {
		return fmt.Errorf("unexpected probe output %q", strings.TrimSpace(string(out)))
	}
	return nil
}

// RunNetnsHelper is the hidden governedcode-worker subcommand (os.Args[1] is
// NetnsExecArg or the inner argument). It never returns.
//
// Outer stage (NetnsExecArg PATH ARGV0 ARGS...): started by the worker as
// an ordinary child, so it is dumpable again after execve (the worker is
// not, and the kernel would not let it write the namespace ID maps of a
// child it forks itself). It starts the inner stage in a new user and
// network namespace and exits with its status.
//
// Inner stage (netnsInnerArg PATH ARGV0 ARGS...): checks that it sees
// only loopback interfaces, brings loopback up (CAP_NET_ADMIN of its own
// user namespace, as an ambient capability), drops every capability and
// executes the tool.
func RunNetnsHelper(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "netns helper: missing arguments")
		os.Exit(126)
	}
	switch args[0] {
	case NetnsExecArg:
		os.Exit(netnsOuter(args[1:]))
	case netnsInnerArg:
		netnsInner(args[1:])
	}
	fmt.Fprintln(os.Stderr, "netns helper: unknown stage")
	os.Exit(126)
}

func netnsOuter(rest []string) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netns helper:", err)
		return 126
	}
	// #nosec G204 -- self is the worker's own binary; rest comes from the worker
	cmd := exec.Command(self, append([]string{netnsInnerArg}, rest...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		AmbientCaps:                []uintptr{capNetAdmin},
		Pdeathsig:                  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "netns helper: cannot create a user and network namespace:", err)
		return 126
	}
	// Forward termination to the tool (the worker normally kills the
	// whole process group instead).
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netns helper:", err)
		return 126
	}
	return 0
}

const (
	capNetAdmin         = 12 // CAP_NET_ADMIN
	prCapAmbient        = 47 // PR_CAP_AMBIENT
	prCapAmbientClear   = 4  // PR_CAP_AMBIENT_CLEAR_ALL
	siocgifflags        = 0x8913
	siocsifflags        = 0x8914
	ifNameSize          = 16
	netnsUnavailableMsg = "netns helper: the tool would not be isolated"
)

func netnsInner(rest []string) {
	if err := onlyLoopback(); err != nil {
		fmt.Fprintln(os.Stderr, netnsUnavailableMsg+":", err)
		os.Exit(126)
	}
	loErr := loopbackUp()
	// The tool runs without any capability, also in its own namespace.
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClear, 0, 0, 0, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "netns helper: clearing ambient capabilities:", e)
		os.Exit(126)
	}
	if len(rest) == 1 && rest[0] == netnsProbe {
		if loErr != nil {
			fmt.Println("netns ok (loopback down: " + loErr.Error() + ")")
		} else {
			fmt.Println("netns ok")
		}
		os.Exit(0)
	}
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "netns helper: missing command")
		os.Exit(126)
	}
	// #nosec G204 -- the tool path and arguments come from the worker's manifest tool
	err := syscall.Exec(rest[0], rest[1:], os.Environ())
	fmt.Fprintln(os.Stderr, "netns helper: exec:", err)
	os.Exit(127)
}

// onlyLoopback fails unless every network interface is a loopback
// interface (the process is in a network namespace of its own).
func onlyLoopback() error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			return fmt.Errorf("interface %s is present", i.Name)
		}
	}
	return nil
}

type ifreqFlags struct {
	name  [ifNameSize]byte
	flags uint16
	_     [22]byte
}

// loopbackUp sets lo up (tools may talk to themselves over loopback).
func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var req ifreqFlags
	copy(req.name[:], "lo")
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocgifflags, uintptr(unsafe.Pointer(&req))); e != 0 { // #nosec G103 -- ioctl(SIOCGIFFLAGS/SIOCSIFFLAGS) needs a pointer to the ifreq struct
		return e
	}
	req.flags |= syscall.IFF_UP
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocsifflags, uintptr(unsafe.Pointer(&req))); e != 0 { // #nosec G103 -- ioctl(SIOCGIFFLAGS/SIOCSIFFLAGS) needs a pointer to the ifreq struct
		return e
	}
	return nil
}
