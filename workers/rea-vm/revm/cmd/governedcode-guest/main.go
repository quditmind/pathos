// governedcode-guest is PID 1 of the throwaway analysis VM (Governed Code 3.1 M11,
// reverse engineering, sandbox tier). It reads the input disk, runs the
// sample under each enabled tool as an unprivileged user (UID 1000) on a
// copy-on-write view of the read-only root file system, writes the
// observed events to the result disk and reboots, which ends the VM
// (QEMU runs with -no-reboot). Everything the sample can touch lives in
// guest RAM and disappears with the VM.
//
// The guest is untrusted once the sample has run: the launcher and the API
// treat its document as untrusted data (size limits, schema validation,
// redaction), and the behaviour rules run in the API, not here.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"pathos-revm/proto"
	"pathos-revm/strace"
)

const (
	newRoot    = "/run/newroot"
	sampleUID  = 1000
	sampleGID  = 1000
	traceDir   = "/run/governedcode" // inside newRoot: root-only
	stracePath = "/usr/bin/strace"
	fridaPath  = "/opt/governedcode/frida/frida-inject"
	fridaHooks = "/opt/governedcode/frida/hooks.js"
	qilingPy   = "/opt/governedcode/qiling/run.py"
	qilingRoot = "/opt/governedcode/qiling/rootfs"
	maxOutput  = 8 << 10
	// pristine is the verified copy of the artifact, outside the sample's
	// view; every tool starts from a fresh copy of it.
	pristine = "/run/pristine/sample"
)

// Traced system calls (strace -e trace=...).
const straceSet = "%file,%network,%process,%creds,ptrace,prctl,mount,umount2,chroot,pivot_root,unshare,setns," +
	"init_module,finit_module,delete_module,kexec_load,reboot,bpf,memfd_create,kill,tgkill,personality"

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "governedcode-guest: "+format+"\n", a...)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(imageVersion())
		return
	}
	if os.Getpid() != 1 {
		logf("must run as PID 1 of the analysis VM")
		os.Exit(2)
	}
	// Keep PID 1's pages in RAM: under memory pressure in the sample's
	// tools, the supervisor and the watchdog must still run on time.
	if err := mlockall(); err != nil {
		logf("mlockall: %v", err)
	}
	doc := proto.GuestDoc{Schema: proto.SchemaGuest, ImageVersion: imageVersion(), Runs: []proto.ToolRun{}, Events: []proto.Event{}}
	state.doc = &doc
	state.finish(run(&doc))
}

// mlockall locks PID 1's current and future pages as they are touched
// (MCL_ONFAULT: no up-front cost for the Go runtime's reservations).
func mlockall() error {
	const mclCurrent, mclFuture, mclOnfault = 1, 2, 4
	_, _, e := syscall.Syscall(syscall.SYS_MLOCKALL, mclCurrent|mclFuture|mclOnfault, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func imageVersion() string {
	b, _ := os.ReadFile("/etc/governedcode-guest-version")
	return strings.TrimSpace(string(b))
}

func mount(src, dst, fstype string, flags uintptr, data string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil && !errors.Is(err, syscall.EROFS) { // #nosec G301 -- inside the VM: directories of the overlay root, readable by the unprivileged sample
		return err
	}
	if err := syscall.Mount(src, dst, fstype, flags, data); err != nil {
		return fmt.Errorf("mount %s on %s: %w", fstype, dst, err)
	}
	return nil
}

const nodevsuid = syscall.MS_NOSUID | syscall.MS_NODEV

func run(doc *proto.GuestDoc) error {
	for _, m := range []struct {
		src, dst, fs string
		flags        uintptr
		data         string
	}{
		{"proc", "/proc", "proc", nodevsuid | syscall.MS_NOEXEC, ""},
		{"sysfs", "/sys", "sysfs", nodevsuid | syscall.MS_NOEXEC | syscall.MS_RDONLY, ""},
		{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID, "mode=0755"},
		{"tmpfs", "/run", "tmpfs", nodevsuid, "mode=0755"},
	} {
		if err := mount(m.src, m.dst, m.fs, m.flags, m.data); err != nil {
			return err
		}
	}
	var uts syscall.Utsname
	if syscall.Uname(&uts) == nil {
		doc.Kernel = cstr(uts.Release[:])
	}
	inDev, err := diskBySerial(proto.SerialInput)
	if err != nil {
		return err
	}
	f, err := os.Open(inDev) // #nosec G304 -- the input block device found by serial
	if err != nil {
		return err
	}
	defer f.Close()
	cfg, art, size, want, err := proto.ReadInput(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return err
	}
	normalise(&cfg)
	state.mu.Lock()
	state.tools, state.budget = cfg.Tools, cfg.BudgetSeconds
	state.mu.Unlock()
	deadline := guestStart.Add(time.Duration(cfg.BudgetSeconds) * time.Second)
	state.startWatchdog(deadline)
	if err := setupRoot(); err != nil {
		return err
	}
	if err := setupCgroup(); err != nil {
		logf("memory cgroup: %v (the tools run without a memory limit)", err)
	} else {
		logf("memory limit of the analysed programs: %d MB", sampleMemMB)
	}
	sample := filepath.Join("/work", cfg.ArtifactName)
	h := sha256.New()
	if err := os.Mkdir("/run/pristine", 0o700); err != nil {
		return err
	}
	if err := writeSample(pristine, io.TeeReader(art, h), size); err != nil {
		return err
	}
	if got := h.Sum(nil); !bytes.Equal(got, want[:]) {
		return errors.New("the artifact on the input disk does not match its SHA-256")
	}
	if err := copySample(newRoot + sample); err != nil {
		return err
	}
	if err := netSetup(cfg); err != nil {
		logf("network setup: %v", err)
	}
	smp := describe(pristine)
	native := smp.Arch == nativeArch()
	out := &tail{}
	// From here on the watchdog may write the document: change it under the lock.
	state.mu.Lock()
	doc.ArtifactSHA = hex.EncodeToString(want[:])
	doc.Sample = smp
	state.out = out
	state.mu.Unlock()
	for _, tool := range cfg.Tools {
		logf("%s: start", tool)
		var tr proto.ToolRun
		var evs []proto.Event
		var trunc bool
		// What is left of the budget, keeping a reserve to write the result.
		tcfg := cfg
		secs, ok := toolSeconds(tool, cfg.SampleSeconds, time.Until(deadline)-resultReserve)
		tcfg.SampleSeconds = secs
		state.setCurrent(tool)
		switch {
		case !ok:
			tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: fmt.Sprintf("not run: too little of the guest's run budget (%d s) left", cfg.BudgetSeconds)}
		case tool == proto.ToolStrace:
			if doc.Sample.Format == "elf" && !native {
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "not a native " + nativeArch() + " binary (Qiling emulates it)"}
				break
			}
			tr, evs, trunc = runStrace(tcfg, sample, out)
		case tool == proto.ToolFrida:
			switch {
			case doc.Sample.Format != "elf" || !native:
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "Frida hooks native ELF programs only"}
			case doc.Sample.Linkage != "dynamic":
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "statically linked: no library calls to hook (strace covers system calls)"}
			default:
				tr, evs, trunc = runHooked(tcfg, tool, []string{fridaPath, "-f", sample, "-s", fridaHooks}, out)
			}
		case tool == proto.ToolQiling:
			switch {
			case doc.Sample.Format != "elf":
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "Qiling runs ELF programs only in this image"}
			case native:
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "native binary: traced directly"}
			case !qilingArch(doc.Sample.Arch):
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "architecture " + doc.Sample.Arch + " is not supported by the emulator"}
			case doc.Sample.Linkage != "static":
				tr = proto.ToolRun{Tool: tool, Status: "skipped", Note: "dynamically linked foreign binaries need that architecture's libraries (not in the image)"}
			default:
				tr, evs, trunc = runHooked(tcfg, tool, []string{"/usr/local/bin/python3", "-I", qilingPy, sample, filepath.Join(qilingRoot, doc.Sample.Arch),
					strconv.Itoa(tcfg.SampleSeconds)}, out)
			}
		}
		if tr.Tool == "" {
			state.setCurrent("")
			continue
		}
		logf("%s: %s (%d events, %d ms) %s", tool, tr.Status, len(evs), tr.DurationMS, tr.Note)
		state.mu.Lock()
		for _, e := range evs {
			if len(doc.Events) >= cfg.MaxEvents {
				trunc = true
				break
			}
			e.Seq = len(doc.Events) + 1
			doc.Events = append(doc.Events, e)
		}
		doc.Truncated = doc.Truncated || trunc
		tr.Events = len(evs)
		doc.Runs = append(doc.Runs, tr)
		state.current = ""
		state.mu.Unlock()
		// The next tool starts from a fresh work directory and /tmp.
		if err := resetWork(sample); err != nil {
			return err
		}
	}
	state.mu.Lock()
	doc.Output = out.String()
	state.mu.Unlock()
	return nil
}

func cstr(b []int8) string {
	var s []byte
	for _, c := range b {
		if c == 0 {
			break
		}
		s = append(s, byte(c)) // #nosec G115 -- utsname bytes (c_char) reinterpreted as bytes
	}
	return string(s)
}

func normalise(c *proto.GuestConfig) {
	if c.SampleSeconds <= 0 || c.SampleSeconds > 1800 {
		c.SampleSeconds = 60
	}
	if c.MaxEvents <= 0 || c.MaxEvents > 50000 {
		c.MaxEvents = 20000
	}
	defer func() {
		if b := proto.GuestBudgetSeconds(c.SampleSeconds, c.Tools); c.BudgetSeconds <= 0 || c.BudgetSeconds > b {
			c.BudgetSeconds = b
		}
	}()
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`).MatchString(c.ArtifactName) || strings.HasPrefix(c.ArtifactName, ".") {
		c.ArtifactName = "sample.bin"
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
}

// diskBySerial finds /dev/vdX whose virtio serial is s.
func diskBySerial(s string) (string, error) {
	for i := 0; i < 50; i++ {
		ents, _ := os.ReadDir("/sys/block")
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join("/sys/block", e.Name(), "serial"))
			if err == nil && strings.TrimSpace(string(b)) == s {
				return "/dev/" + e.Name(), nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", fmt.Errorf("no disk with serial %s", s)
}

// setupRoot builds the sample's view: an overlay of the read-only root
// file system with a RAM upper layer, its own /proc, /dev, /tmp and /work
// (tmpfs) and a root-only directory for traces.
func setupRoot() error {
	if err := mount("tmpfs", "/run/ov", "tmpfs", nodevsuid, "mode=0700"); err != nil {
		return err
	}
	for _, d := range []string{"/run/ov/upper", "/run/ov/work", newRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil { // #nosec G301 -- inside the VM: the sample needs to traverse these directories
			return err
		}
	}
	if err := mount("overlay", newRoot, "overlay", 0, "lowerdir=/,upperdir=/run/ov/upper,workdir=/run/ov/work"); err != nil {
		return err
	}
	for _, m := range []struct {
		src, dst, fs string
		flags        uintptr
		data         string
	}{
		{"proc", newRoot + "/proc", "proc", nodevsuid | syscall.MS_NOEXEC, ""},
		{"tmpfs", newRoot + "/dev", "tmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC, "mode=0755"},
		{"tmpfs", newRoot + "/tmp", "tmpfs", nodevsuid, "mode=1777"},
		{"tmpfs", newRoot + "/work", "tmpfs", nodevsuid, "mode=0755,uid=1000,gid=1000"},
		{"tmpfs", newRoot + traceDir, "tmpfs", nodevsuid | syscall.MS_NOEXEC, "mode=0700"},
		{"tmpfs", newRoot + "/home/sample", "tmpfs", nodevsuid, "mode=0755,uid=1000,gid=1000"},
	} {
		if err := mount(m.src, m.dst, m.fs, m.flags, m.data); err != nil {
			return err
		}
	}
	return makeDev(newRoot + "/dev")
}

// makeDev fills the sample's /dev (a tmpfs of its own, not the guest's
// devtmpfs): only the character devices programs expect. The sample sees
// no block devices, so neither the input nor the result disk.
func makeDev(dir string) error {
	for _, d := range []struct {
		name         string
		major, minor uint32
		mode         uint32
	}{{"null", 1, 3, 0o666}, {"zero", 1, 5, 0o666}, {"full", 1, 7, 0o666}, {"random", 1, 8, 0o666}, {"urandom", 1, 9, 0o666}, {"tty", 5, 0, 0o666}} {
		p := filepath.Join(dir, d.name)
		if err := syscall.Mknod(p, syscall.S_IFCHR|d.mode, int(d.major<<8|d.minor)); err != nil { // #nosec G115 -- small constants
			return fmt.Errorf("mknod %s: %w", p, err)
		}
		if err := os.Chmod(p, os.FileMode(d.mode)); err != nil {
			return err
		}
	}
	for name, target := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	for _, d := range []string{"shm", "pts"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil { // #nosec G301 -- inside the VM: the sample's own /dev
			return err
		}
		if err := os.Chmod(filepath.Join(dir, d), 0o1777|os.ModeSticky); err != nil { // #nosec G302 -- like /dev/shm
			return err
		}
	}
	return nil
}

func writeSample(path string, r io.Reader, size int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- root-only copy
	if err != nil {
		return err
	}
	if n, err := io.Copy(f, r); err != nil || n != size {
		_ = f.Close()
		return fmt.Errorf("artifact copy: %d of %d bytes: %v", n, size, err)
	}
	return f.Close()
}

// copySample puts a fresh copy of the verified artifact into the sample's
// work directory, owned by the sample's user and executable.
func copySample(dst string) error {
	in, err := os.Open(pristine)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) // #nosec G302 G304 -- the sample must be executable
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chown(dst, sampleUID, sampleGID)
}

func resetWork(sample string) error {
	killSample()
	for _, d := range []string{newRoot + "/work", newRoot + "/tmp", newRoot + "/home/sample"} {
		_ = syscall.Unmount(d, syscall.MNT_DETACH)
	}
	_ = mount("tmpfs", newRoot+"/tmp", "tmpfs", nodevsuid, "mode=1777")
	_ = mount("tmpfs", newRoot+"/work", "tmpfs", nodevsuid, "mode=0755,uid=1000,gid=1000")
	_ = mount("tmpfs", newRoot+"/home/sample", "tmpfs", nodevsuid, "mode=0755,uid=1000,gid=1000")
	return copySample(newRoot + sample)
}

func nativeArch() string {
	if runtime.GOARCH == "amd64" {
		return "x86_64"
	}
	return runtime.GOARCH
}

func describe(path string) proto.Sample {
	s := proto.Sample{Format: "unknown"}
	f, err := elf.Open(path)
	if err != nil {
		b := make([]byte, 2)
		if fh, err := os.Open(path); err == nil { // #nosec G304 -- the sample
			_, _ = io.ReadFull(fh, b)
			_ = fh.Close()
		}
		if string(b) == "#!" {
			s.Format, s.Arch, s.Linkage = "script", nativeArch(), "interpreted"
		}
		return s
	}
	defer f.Close()
	s.Format = "elf"
	switch f.Machine {
	case elf.EM_X86_64:
		s.Arch = "x86_64"
	case elf.EM_386:
		s.Arch = "x86"
	case elf.EM_AARCH64:
		s.Arch = "aarch64"
	case elf.EM_ARM:
		s.Arch = "arm"
	case elf.EM_MIPS:
		s.Arch = "mips"
	case elf.EM_RISCV:
		s.Arch = "riscv64"
	case elf.EM_PPC64:
		s.Arch = "ppc64"
	default:
		s.Arch = strings.ToLower(strings.TrimPrefix(f.Machine.String(), "EM_"))
	}
	s.Linkage = "static"
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			s.Linkage = "dynamic"
			b := make([]byte, min(p.Filesz, 256))
			if _, err := p.ReadAt(b, 0); err == nil {
				s.Interp = strings.TrimRight(string(b), "\x00")
			}
		}
	}
	return s
}

func qilingArch(a string) bool {
	switch a {
	case "x86", "aarch64", "arm", "mips", "riscv64":
		return true
	}
	return false
}

// tail keeps the last maxOutput bytes of the sample's output.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > maxOutput {
		t.b = t.b[len(t.b)-maxOutput:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.ToValidUTF8(string(t.b), "?")
}

func sampleEnv(cfg proto.GuestConfig) []string {
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/sample", "LANG=C.UTF-8", "TMPDIR=/tmp", "USER=sample"}
	if cfg.Egress && cfg.EgressProxy != "" {
		p := "http://" + cfg.EgressProxy
		env = append(env, "HTTP_PROXY="+p, "HTTPS_PROXY="+p, "http_proxy="+p, "https_proxy="+p)
	}
	return env
}

// supervise runs cmd until it exits or the sample's time is up; then every
// process of the sample's UID is killed until none is left.
//
// finished, if set, reports that the sample is done although cmd still
// runs (a hooking tool that stays attached after its target exited); it is
// polled and, once true twice in a row, cmd is stopped as finished.
// runningList names the sample user's processes still alive (for the note
// of a run that hit the time limit).
func runningList() string {
	var names []string
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		st, err := os.Stat("/proc/" + e.Name())
		if err != nil {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != sampleUID {
			continue
		}
		stat, _ := os.ReadFile("/proc/" + e.Name() + "/stat")
		state := "?"
		if i := bytes.LastIndexByte(stat, ')'); i > 0 && i+2 < len(stat) {
			state = string(stat[i+2])
		}
		comm, _ := os.ReadFile("/proc/" + e.Name() + "/comm")
		names = append(names, strings.TrimSpace(string(comm))+"["+state+"]")
		if len(names) >= 10 {
			break
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "; still running: " + strings.Join(names, ", ")
}

// alive reports whether pid exists and is not a zombie.
func alive(pid int) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(stat, ')')
	return i <= 0 || i+2 >= len(stat) || (stat[i+2] != 'Z' && stat[i+2] != 'X')
}

// killSampleProcs kills every process of the sample's UID (repeatedly, so
// a forking sample cannot outrun it).
func killSampleProcs() {
	killCgroup()
	for round := 0; round < 50; round++ {
		found := false
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid == 1 {
				continue
			}
			b, err := os.ReadFile("/proc/" + e.Name() + "/status")
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "Uid:"); ok {
					fs := strings.Fields(v)
					for _, u := range fs {
						if u == strconv.Itoa(sampleUID) {
							_ = syscall.Kill(pid, syscall.SIGKILL)
							found = true
							break
						}
					}
				}
			}
		}
		if !found {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func runStrace(cfg proto.GuestConfig, sample string, out *tail) (proto.ToolRun, []proto.Event, bool) {
	tr := proto.ToolRun{Tool: proto.ToolStrace}
	logPath := traceDir + "/strace.log"
	start := time.Now()
	// #nosec G204 -- fixed strace path; the sample path is the VM's own copy (/work/<checked name>)
	cmd := exec.Command(stracePath, "-f", "-ttt", "-qq", "-s", "256", "--seccomp-bpf", "-o", logPath, "-u", "sample",
		"-e", "trace="+straceSet, "--", sample)
	cmd.Dir = "/work"
	cmd.Env = sampleEnv(cfg)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = inCgroup(&syscall.SysProcAttr{Chroot: newRoot, Setsid: true})
	oom := oomKills()
	res, err := supervise(cmd, limits{startup: proto.StartupSeconds(proto.ToolStrace), seconds: cfg.SampleSeconds}, nil, nil)
	tr.DurationMS = time.Since(start).Milliseconds()
	tr.ExitCode = res.exit
	switch {
	case err != nil:
		tr.Status, tr.Note = "failed", err.Error()
		return tr, nil, false
	case res.timedOut:
		tr.Status, tr.Note = "timed_out", fmt.Sprintf("stopped after %d s (the sample's time limit)%s", cfg.SampleSeconds, stuckNote(res))
	default:
		tr.Status = "ok"
	}
	tr.Note = strings.TrimPrefix(tr.Note+oomNote(oom), "; ")
	f, err := os.Open(newRoot + logPath) // #nosec G304 -- fixed path
	if err != nil {
		tr.Status, tr.Note = "failed", "no trace: "+err.Error()
		return tr, nil, false
	}
	defer f.Close()
	evs, trunc := strace.Parse(f, start.UnixMilli(), cfg.MaxEvents)
	return tr, evs, trunc
}

var (
	evtPrefix = []byte("GOVERNED_CODE_EVT ")
	readyLine = []byte("GOVERNED_CODE_READY")
)

func stuckNote(r superviseResult) string {
	if r.stuck {
		return fmt.Sprintf("; the tool did not exit within %d s of being killed", proto.ToolTeardownSeconds)
	}
	return ""
}

// runHooked runs a hook-based tool (Frida, Qiling) as the sample's user;
// the tool prints one "GOVERNED_CODE_EVT {json}" line per observed call, anything
// else is the sample's output.
func runHooked(cfg proto.GuestConfig, tool string, argv []string, out *tail) (proto.ToolRun, []proto.Event, bool) {
	tr := proto.ToolRun{Tool: tool}
	start := time.Now()
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- fixed tool paths
	cmd.Dir = "/work"
	cmd.Env = sampleEnv(cfg)
	cmd.SysProcAttr = inCgroup(&syscall.SysProcAttr{Chroot: newRoot, Setsid: true, Credential: &syscall.Credential{Uid: sampleUID, Gid: sampleGID}})
	oom := oomKills()
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, out
	var evs []proto.Event
	trunc := false
	// Qiling prints GOVERNED_CODE_READY when the emulator is loaded and about to
	// run the sample: its startup (Python imports) has its own allowance.
	var ready atomic.Bool
	var readyAt atomic.Int64 // ms after start
	// The sample's PID as the hooks report it (Frida: Process.id).
	var samplePID atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if bytes.Equal(bytes.TrimSpace(line), readyLine) {
				readyAt.Store(time.Since(start).Milliseconds())
				ready.Store(true)
				continue
			}
			i := bytes.Index(line, evtPrefix)
			if i < 0 {
				_, _ = out.Write(append(line, '\n'))
				continue
			}
			var e proto.Event
			if json.Unmarshal(line[i+len(evtPrefix):], &e) != nil || e.Name == "" {
				continue
			}
			if len(evs) >= cfg.MaxEvents {
				trunc = true
				continue
			}
			e.Tool = tool
			if e.PID > 0 {
				samplePID.CompareAndSwap(0, int64(e.PID))
			}
			if e.TMS == 0 {
				e.TMS = time.Since(start).Milliseconds()
			}
			if len(e.Args) > 300 {
				e.Args = e.Args[:300] + "…"
			}
			evs = append(evs, e)
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	var finished func() bool
	if tool == proto.ToolFrida {
		// frida-inject stays attached after the sample has exited: the
		// run is finished once the sample's process is gone.
		finished = func() bool {
			pid := samplePID.Load()
			return pid > 0 && !alive(int(pid))
		}
	}
	lim := limits{startup: proto.StartupSeconds(tool), seconds: cfg.SampleSeconds}
	if tool == proto.ToolQiling {
		lim.ready = ready.Load
	}
	var left string
	onTimeout := func() { left = runningList() }
	res, err := supervise(cmd, lim, finished, onTimeout)
	// Ends the reader even if a stuck process still holds the pipe.
	_ = pw.Close()
	wg.Wait()
	tr.DurationMS = time.Since(start).Milliseconds()
	tr.ExitCode = res.exit
	switch {
	case err != nil:
		tr.Status, tr.Note = "failed", err.Error()
	case res.notStarted:
		tr.Status, tr.Note = "timed_out", fmt.Sprintf("%s did not start the sample within its %d s startup allowance%s%s", tool, lim.startup, left, stuckNote(res))
	case res.timedOut:
		tr.Status, tr.Note = "timed_out", fmt.Sprintf("stopped after %d s (the sample's time limit)%s%s", cfg.SampleSeconds, left, stuckNote(res))
	case len(evs) == 0 && res.exit != 0:
		tr.Status, tr.Note = "failed", fmt.Sprintf("%s exited with %d and reported no calls", tool, res.exit)
	default:
		tr.Status = "ok"
	}
	if ms := readyAt.Load(); ms > 0 {
		tr.Note += fmt.Sprintf("; the emulator started in %.1f s", float64(ms)/1000)
	}
	tr.Note = strings.TrimPrefix(tr.Note+oomNote(oom), "; ")
	return tr, evs, trunc
}

func writeResult(doc *proto.GuestDoc) error {
	raw, err := json.Marshal(doc)
	for err == nil && len(raw) > proto.MaxResult-4096 && len(doc.Events) > 0 {
		doc.Events = doc.Events[:len(doc.Events)/2]
		doc.Truncated = true
		raw, err = json.Marshal(doc)
	}
	if err != nil {
		return err
	}
	frame, err := proto.EncodeResult(raw)
	if err != nil {
		return err
	}
	dev, err := diskBySerial(proto.SerialResult)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(dev, os.O_WRONLY|os.O_SYNC, 0) // #nosec G304 -- the result block device found by serial
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(frame, 0); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Sync()
	return f.Close()
}

// --- network (egress opt-in only) -------------------------------------------

type ifreqAddr struct {
	Name [16]byte
	Addr syscall.RawSockaddrInet4
	_    [8]byte
}

type ifreqFlags struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func ifUp(fd int, name string) error {
	var r ifreqFlags
	copy(r.Name[:], name)
	if err := ioctl(fd, syscall.SIOCGIFFLAGS, unsafe.Pointer(&r)); err != nil { // #nosec G103 -- SIOCGIFFLAGS needs a pointer to struct ifreq
		return err
	}
	r.Flags |= syscall.IFF_UP | syscall.IFF_RUNNING
	return ioctl(fd, syscall.SIOCSIFFLAGS, unsafe.Pointer(&r)) // #nosec G103 -- SIOCSIFFLAGS needs a pointer to struct ifreq
}

func setAddr(fd int, name string, req uintptr, ip [4]byte) error {
	var r ifreqAddr
	copy(r.Name[:], name)
	r.Addr.Family = syscall.AF_INET
	r.Addr.Addr = ip
	return ioctl(fd, req, unsafe.Pointer(&r)) // #nosec G103 -- interface ioctls need a pointer to struct ifreq
}

// netSetup brings up the loopback interface and, only with the egress
// opt-in (the VM then has one network device whose only reachable peer is
// the egress proxy relay at 10.0.2.100), eth0 as 10.0.2.15/24. No default
// route: nothing but the on-link proxy address is reachable.
func netSetup(cfg proto.GuestConfig) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := ifUp(fd, "lo"); err != nil {
		return err
	}
	if !cfg.Egress {
		return nil
	}
	if err := setAddr(fd, "eth0", syscall.SIOCSIFADDR, [4]byte{10, 0, 2, 15}); err != nil {
		return fmt.Errorf("eth0: %w", err)
	}
	if err := setAddr(fd, "eth0", syscall.SIOCSIFNETMASK, [4]byte{255, 255, 255, 0}); err != nil {
		return err
	}
	return ifUp(fd, "eth0")
}
