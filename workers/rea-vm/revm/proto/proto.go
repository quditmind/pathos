// Package proto is the narrow channel between pathos-revm (the VM launcher
// in the sandbox runner) and governedcode-guest (PID 1 of the throwaway VM).
//
// The host hands the guest exactly one read-only virtio block device, the
// input disk: a header, the guest configuration (JSON) and the artifact.
// The guest answers on exactly one other block device, the result disk: a
// header with the length and SHA-256 of one JSON document. Neither side
// mounts a file system the other side wrote: both disks are raw byte
// layouts read with explicit size limits, so a compromised guest cannot
// hand the host a malicious file system image. There are no shared
// directories (no 9p, virtio-fs or host mounts) and, by default, no network
// device.
package proto

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Magic numbers of the two disks.
var (
	InputMagic  = [8]byte{'P', 'T', 'H', 'R', 'E', 'V', 'M', 1}
	ResultMagic = [8]byte{'P', 'T', 'H', 'R', 'E', 'S', 0, 1}
)

// Disk serial numbers (virtio-blk serial=...): the guest finds its disks by
// serial, never by probe order.
const (
	SerialRoot   = "governedcode-root"
	SerialInput  = "governedcode-input"
	SerialResult = "governedcode-result"
)

// Limits of the channel.
const (
	MaxConfig       = 64 << 10
	MaxArtifact     = 1 << 30
	MaxResult       = 32 << 20
	ResultHeaderLen = 8 + 8 + 32
	inputHeaderLen  = 8 + 4 + 8 + 32
)

// Tools the guest knows.
const (
	ToolStrace = "strace"
	ToolFrida  = "frida"
	ToolQiling = "qiling"
)

// Tools lists every dynamic-analysis tool, in run order.
var Tools = []string{ToolStrace, ToolFrida, ToolQiling}

// Time budget of a run. Every tool gets a startup allowance before the
// sample's time limit (SampleSeconds) starts: Qiling imports Python
// packages and loads the program, which is slow on a busy or nested-KVM
// host. After a tool is killed the guest waits at most ToolTeardownSeconds
// for it. The guest enforces each limit itself and, at the end of its
// whole budget (GuestBudgetSeconds, counted from the guest's start), writes
// whatever it has as a partial result, so a slow or hung tool never costs
// the run its result.
const (
	GuestSetupSeconds   = 15
	ToolTeardownSeconds = 10
)

// StartupSeconds is a tool's startup allowance.
func StartupSeconds(tool string) int {
	switch tool {
	case ToolQiling:
		return 60
	case ToolFrida:
		return 15
	default:
		return 5
	}
}

// GuestBudgetSeconds is the guest's whole run time for the given limits:
// setup plus, per tool, its startup allowance, the sample's time limit and
// the teardown.
func GuestBudgetSeconds(sampleSeconds int, tools []string) int {
	n := GuestSetupSeconds
	for _, t := range tools {
		n += StartupSeconds(t) + sampleSeconds + ToolTeardownSeconds
	}
	return n
}

// GuestConfig is the guest's configuration (input disk).
type GuestConfig struct {
	// ArtifactName is a safe file name (letters, digits, . _ -).
	ArtifactName string `json:"artifact_name"`
	// SampleSeconds bounds each tool's run of the sample (after the tool's
	// startup allowance).
	SampleSeconds int `json:"sample_seconds"`
	// BudgetSeconds is the guest's whole run time from its start; at its
	// end the guest writes a partial result (GuestBudgetSeconds if zero).
	BudgetSeconds int      `json:"budget_seconds,omitempty"`
	Tools         []string `json:"tools"`
	MaxEvents     int      `json:"max_events"`
	// Egress: the guest has a network device whose only reachable address
	// is the egress proxy relay (EgressProxy, host:port inside the VM).
	Egress      bool   `json:"egress"`
	EgressProxy string `json:"egress_proxy,omitempty"`
}

// WriteInput writes the input disk.
func WriteInput(w io.Writer, cfg GuestConfig, artifact io.Reader, size int64, sum [32]byte) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if len(raw) > MaxConfig {
		return errors.New("guest configuration too large")
	}
	if size < 0 || size > MaxArtifact {
		return fmt.Errorf("artifact too large (at most %d bytes)", MaxArtifact)
	}
	var h [inputHeaderLen]byte
	copy(h[:8], InputMagic[:])
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(raw))) // #nosec G115 -- bounded by MaxConfig
	binary.LittleEndian.PutUint64(h[12:20], uint64(size))    // #nosec G115 -- non-negative, bounded
	copy(h[20:52], sum[:])
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	n, err := io.CopyN(w, artifact, size)
	if err != nil {
		return fmt.Errorf("artifact copy (%d of %d bytes): %w", n, size, err)
	}
	// Pad to the sector size.
	if pad := (inputHeaderLen + int64(len(raw)) + size) % 512; pad != 0 {
		_, err = w.Write(make([]byte, 512-pad))
	}
	return err
}

// ReadInput reads the input disk header and configuration; the returned
// reader yields exactly the artifact bytes and the sum is the expected
// SHA-256 of them.
func ReadInput(r io.Reader) (GuestConfig, io.Reader, int64, [32]byte, error) {
	var cfg GuestConfig
	var sum [32]byte
	var h [inputHeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return cfg, nil, 0, sum, err
	}
	if !bytes.Equal(h[:8], InputMagic[:]) {
		return cfg, nil, 0, sum, errors.New("input disk: bad magic")
	}
	cl := binary.LittleEndian.Uint32(h[8:12])
	al := binary.LittleEndian.Uint64(h[12:20])
	copy(sum[:], h[20:52])
	if cl > MaxConfig || al > MaxArtifact {
		return cfg, nil, 0, sum, errors.New("input disk: sizes out of range")
	}
	raw := make([]byte, cl)
	if _, err := io.ReadFull(r, raw); err != nil {
		return cfg, nil, 0, sum, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, nil, 0, sum, fmt.Errorf("input disk: configuration: %w", err)
	}
	return cfg, io.LimitReader(r, int64(al)), int64(al), sum, nil // #nosec G115 -- bounded by MaxArtifact
}

// EncodeResult frames a result document for the result disk.
func EncodeResult(payload []byte) ([]byte, error) {
	if len(payload) > MaxResult {
		return nil, errors.New("result too large")
	}
	out := make([]byte, ResultHeaderLen+len(payload))
	copy(out[:8], ResultMagic[:])
	binary.LittleEndian.PutUint64(out[8:16], uint64(len(payload)))
	sum := sha256.Sum256(payload)
	copy(out[16:48], sum[:])
	copy(out[48:], payload)
	return out, nil
}

// ErrNoResult means the guest wrote nothing (the result disk is still
// zero): it crashed, was killed at the deadline or never booted.
var ErrNoResult = errors.New("the guest wrote no result")

// DecodeResult reads a framed result from the result disk (r is the whole
// disk, size its length). It never trusts the guest's length beyond the
// disk size and MaxResult, and checks the SHA-256 and that the payload is
// one JSON value.
func DecodeResult(r io.ReaderAt, size int64) ([]byte, error) {
	var h [ResultHeaderLen]byte
	if _, err := r.ReadAt(h[:], 0); err != nil {
		return nil, err
	}
	if h == [ResultHeaderLen]byte{} {
		return nil, ErrNoResult
	}
	if !bytes.Equal(h[:8], ResultMagic[:]) {
		return nil, errors.New("result disk: bad magic")
	}
	n := binary.LittleEndian.Uint64(h[8:16])
	if n > MaxResult || int64(n) > size-ResultHeaderLen { // #nosec G115 -- n <= MaxResult
		return nil, errors.New("result disk: length out of range")
	}
	payload := make([]byte, n)
	if _, err := r.ReadAt(payload, ResultHeaderLen); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], h[16:48]) {
		return nil, errors.New("result disk: checksum mismatch")
	}
	if !json.Valid(payload) {
		return nil, errors.New("result disk: not JSON")
	}
	return payload, nil
}

// SchemaGuest is the guest's document; Schema the launcher's document that
// wraps it (what the worker uploads).
const (
	SchemaGuest = "governedcode.rea.dynamic.guest/v1"
	Schema      = "governedcode.rea.dynamic/v1"
)

// Sample describes the executed artifact as the guest saw it.
type Sample struct {
	Format  string `json:"format"`  // elf, script, unknown
	Arch    string `json:"arch"`    // x86_64, aarch64, arm, mips, riscv64, ...
	Linkage string `json:"linkage"` // static, dynamic
	Interp  string `json:"interp,omitempty"`
}

// ToolRun is one tool's pass over the sample.
type ToolRun struct {
	Tool       string `json:"tool"`
	Status     string `json:"status"` // ok, failed, skipped, timed_out
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Events     int    `json:"events"`
	Note       string `json:"note,omitempty"`
}

// Event is one observed call: a system call (strace, qiling) or a library
// call (frida). Path, Path2, Flags, Addr and Family are extracted fields;
// Args is the raw argument text (bounded).
type Event struct {
	Seq    int    `json:"seq"`
	TMS    int64  `json:"t_ms"`
	Tool   string `json:"tool"`
	PID    int    `json:"pid"`
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	Path2  string `json:"path2,omitempty"`
	Flags  string `json:"flags,omitempty"`
	Family string `json:"family,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Ret    string `json:"ret,omitempty"`
	Errno  string `json:"errno,omitempty"`
	Args   string `json:"args,omitempty"`
}

// GuestDoc is what the guest reports (untrusted: the sample ran in the
// same VM).
type GuestDoc struct {
	Schema       string    `json:"schema"`
	ImageVersion string    `json:"image_version"`
	Kernel       string    `json:"kernel"`
	ArtifactSHA  string    `json:"artifact_sha256"`
	Sample       Sample    `json:"sample"`
	Runs         []ToolRun `json:"runs"`
	Events       []Event   `json:"events"`
	Truncated    bool      `json:"truncated,omitempty"`
	// Partial: the guest's run budget ran out and it wrote what it had.
	Partial bool `json:"partial,omitempty"`
	// Output is the end of the sample's stdout and stderr (bounded).
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// VM is what the launcher reports about the VM itself.
type VM struct {
	Accel        string `json:"accel"` // always kvm
	QEMU         string `json:"qemu"`
	MemoryMB     int    `json:"memory_mb"`
	VCPUs        int    `json:"vcpus"`
	DurationMS   int64  `json:"duration_ms"`
	Exit         string `json:"exit"` // poweroff, timeout, error
	Network      string `json:"network"`
	ImageVersion string `json:"image_version"`
	KernelSHA256 string `json:"kernel_sha256"`
	RootfsSHA256 string `json:"rootfs_sha256"`
	ConsoleTail  string `json:"console_tail,omitempty"`
}

// Doc is the launcher's output (governedcode.rea.dynamic/v1).
type Doc struct {
	Schema         string    `json:"schema"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
	VM             VM        `json:"vm"`
	Guest          *GuestDoc `json:"guest,omitempty"`
	GuestError     string    `json:"guest_error,omitempty"`
}
