package rea

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
)

// The document of a dynamic analysis (Governed Code 3.1 M11, sandbox tier):
// governedcode.rea.dynamic/v1, written by pathos-revm in the worker-rea-vm
// sandbox runner. Its "vm" part describes the VM (written by the launcher);
// its "guest" part is what the guest reported after the artifact ran in
// it, so it is untrusted data: every field is bounded, names are checked
// against a fixed pattern, strings are made valid UTF-8 without control
// characters and secrets are redacted before anything is stored.

// DynamicSchema is the schema of the launcher's document.
const DynamicSchema = "governedcode.rea.dynamic/v1"

// dynamicGuestSchema is the schema of the guest's part.
const dynamicGuestSchema = "governedcode.rea.dynamic.guest/v1"

// Limits of a stored dynamic analysis.
const (
	maxDynamicDoc    = 64 << 20
	MaxDynamicEvents = 20000
)

// DynamicTools are the tools of the sandbox tier, in run order.
var DynamicTools = []ToolInfo{
	{Key: "strace", Name: "strace", License: "LGPL-2.1-or-later", Purpose: "System-call trace of native programs (every process of the sample)"},
	{Key: "frida", Name: "Frida (frida-inject)", License: "wxWindows-exception-3.1", Purpose: "C library call hooks of dynamically linked native programs"},
	{Key: "qiling", Name: "Qiling", License: "GPL-2.0-only", Purpose: "Emulation of statically linked programs of other architectures (aarch64, arm, mips, riscv64, x86)"},
}

func dynamicToolKeys() []string {
	out := make([]string, len(DynamicTools))
	for i, t := range DynamicTools {
		out[i] = t.Key
	}
	return out
}

// DynDoc is governedcode.rea.dynamic/v1.
type DynDoc struct {
	Schema         string    `json:"schema"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
	VM             DynVM     `json:"vm"`
	Guest          *DynGuest `json:"guest"`
	GuestError     string    `json:"guest_error"`
}

// DynVM is what the launcher reports about the VM.
type DynVM struct {
	Accel        string `json:"accel"`
	QEMU         string `json:"qemu"`
	MemoryMB     int    `json:"memory_mb"`
	VCPUs        int    `json:"vcpus"`
	DurationMS   int64  `json:"duration_ms"`
	Exit         string `json:"exit"`
	Network      string `json:"network"`
	ImageVersion string `json:"image_version"`
	KernelSHA256 string `json:"kernel_sha256"`
	RootfsSHA256 string `json:"rootfs_sha256"`
	ConsoleTail  string `json:"console_tail,omitempty"`
}

// DynGuest is the guest's report.
type DynGuest struct {
	Schema       string       `json:"schema"`
	ImageVersion string       `json:"image_version"`
	Kernel       string       `json:"kernel"`
	ArtifactSHA  string       `json:"artifact_sha256"`
	Sample       DynSample    `json:"sample"`
	Runs         []DynToolRun `json:"runs"`
	Events       []DynEvent   `json:"events"`
	Truncated    bool         `json:"truncated"`
	// Partial: the guest's run budget ran out; the runs say which tool
	// was cut short.
	Partial bool   `json:"partial"`
	Output  string `json:"output"`
	Error   string `json:"error"`
}

// DynSample describes the executed artifact.
type DynSample struct {
	Format  string `json:"format"`
	Arch    string `json:"arch"`
	Linkage string `json:"linkage"`
	Interp  string `json:"interp,omitempty"`
}

// DynToolRun is one tool's pass over the sample.
type DynToolRun struct {
	Tool       string `json:"tool"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Events     int    `json:"events"`
	Note       string `json:"note,omitempty"`
}

// DynEvent is one observed call.
type DynEvent struct {
	Seq      int    `json:"seq"`
	TMS      int64  `json:"t_ms"`
	Tool     string `json:"tool"`
	PID      int    `json:"pid"`
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Path2    string `json:"path2,omitempty"`
	Flags    string `json:"flags,omitempty"`
	Family   string `json:"family,omitempty"`
	Addr     string `json:"addr,omitempty"`
	Ret      string `json:"ret,omitempty"`
	Errno    string `json:"errno,omitempty"`
	Args     string `json:"args,omitempty"`
	Category string `json:"category,omitempty"`
}

var (
	dynNameRe  = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	dynShortRe = regexp.MustCompile(`^[A-Za-z0-9_.:+\-\[\]]{0,32}$`)
)

// ParseDynamicDoc validates and sanitises a dynamic-analysis document for
// the artifact with the given SHA-256. A run that did not use KVM is
// refused: the sandbox tier never accepts results from anything but a KVM
// virtual machine.
func ParseDynamicDoc(raw []byte, sha string) (*DynDoc, error) {
	if len(raw) > maxDynamicDoc {
		return nil, invalid("the document is larger than %d MiB", maxDynamicDoc>>20)
	}
	var d DynDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&d); err != nil {
		return nil, invalid("the document is not valid JSON: %v", err)
	}
	switch {
	case d.Schema != DynamicSchema:
		return nil, invalid("schema must be %s", DynamicSchema)
	case d.ArtifactSHA256 != sha:
		return nil, invalid("the document describes another artifact")
	case d.VM.Accel != "kvm":
		return nil, invalid("the run did not use a KVM virtual machine (accel %q); its result is refused", text(d.VM.Accel, 32))
	}
	v := &d.VM
	v.QEMU, v.Exit, v.Network, v.ImageVersion = text(v.QEMU, 100), text(v.Exit, 16), text(v.Network, 32), text(v.ImageVersion, 64)
	if !sha256Re.MatchString(v.KernelSHA256) {
		v.KernelSHA256 = ""
	}
	if !sha256Re.MatchString(v.RootfsSHA256) {
		v.RootfsSHA256 = ""
	}
	v.ConsoleTail = redactSecrets(text(v.ConsoleTail, 4000))
	v.MemoryMB, v.VCPUs, v.DurationMS = max(v.MemoryMB, 0), max(v.VCPUs, 0), max(v.DurationMS, 0)
	d.GuestError = redactSecrets(text(d.GuestError, 1000))
	g := d.Guest
	if g == nil {
		return &d, nil
	}
	if g.Schema != dynamicGuestSchema {
		return nil, invalid("guest schema must be %s", dynamicGuestSchema)
	}
	if g.ArtifactSHA != "" && g.ArtifactSHA != sha {
		return nil, invalid("the guest reports another artifact")
	}
	g.ImageVersion, g.Kernel = text(g.ImageVersion, 64), text(g.Kernel, 64)
	g.Sample = DynSample{Format: short(g.Sample.Format), Arch: short(g.Sample.Arch), Linkage: short(g.Sample.Linkage),
		Interp: text(g.Sample.Interp, 256)}
	tools := dynamicToolKeys()
	runs := make([]DynToolRun, 0, len(g.Runs))
	for _, r := range g.Runs {
		if !slices.Contains(tools, r.Tool) || !slices.Contains([]string{"ok", "failed", "skipped", "timed_out"}, r.Status) || len(runs) >= len(tools) {
			continue
		}
		r.Note = redactSecrets(text(r.Note, 500))
		r.DurationMS, r.Events = max(r.DurationMS, 0), max(r.Events, 0)
		runs = append(runs, r)
	}
	g.Runs = runs
	if len(g.Events) > MaxDynamicEvents {
		g.Events, g.Truncated = g.Events[:MaxDynamicEvents], true
	}
	evs := make([]DynEvent, 0, len(g.Events))
	for _, e := range g.Events {
		if !slices.Contains(tools, e.Tool) || !dynNameRe.MatchString(e.Name) {
			continue
		}
		e.Seq = len(evs) + 1
		e.TMS = max(e.TMS, 0)
		if e.PID < 0 || e.PID > 1<<22 { // Linux pid_max
			e.PID = 0
		}
		e.Path, e.Path2 = redactSecrets(text(e.Path, 1024)), redactSecrets(text(e.Path2, 1024))
		e.Flags, e.Addr = text(e.Flags, 200), redactSecrets(text(e.Addr, 100))
		e.Family, e.Ret, e.Errno = short(e.Family), short(e.Ret), short(e.Errno)
		e.Args = redactSecrets(text(e.Args, 400))
		e.Category = ""
		evs = append(evs, e)
	}
	g.Events = evs
	g.Output = redactSecrets(text(g.Output, 8000))
	g.Error = redactSecrets(text(g.Error, 1000))
	return &d, nil
}

// short keeps a short token (errno names, families, return values).
func short(s string) string {
	if dynShortRe.MatchString(s) {
		return s
	}
	return ""
}
