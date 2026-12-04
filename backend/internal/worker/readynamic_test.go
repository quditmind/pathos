package worker

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestREVMConfigNormalise(t *testing.T) {
	c := REVMConfig{Tools: []string{"qiling", "bogus", "strace"}, MemoryMB: 99999, VCPUs: 9, SampleSeconds: 1, MaxEvents: -1}
	c.normalise()
	if strings.Join(c.Tools, ",") != "strace,qiling" {
		t.Errorf("tools: %v (run order, unknown dropped)", c.Tools)
	}
	if c.MemoryMB != 2048 || c.VCPUs != 1 || c.SampleSeconds != 60 || c.MaxEvents != 20000 {
		t.Errorf("defaults not applied: %+v", c)
	}
	var empty REVMConfig
	empty.normalise()
	if len(empty.Tools) != 1 || empty.Tools[0] != "strace" {
		t.Errorf("no tools must fall back to strace: %v", empty.Tools)
	}
	// 3 min (image check, boot, result, runner) + 15 s setup + per tool
	// startup allowance, the sample's limit and 10 s teardown.
	if got := (REVMConfig{Tools: []string{"strace", "frida"}, SampleSeconds: 60}).vmTimeout(); got != 3*time.Minute+(15+(5+60+10)+(15+60+10))*time.Second {
		t.Errorf("vmTimeout %s", got)
	}
	if got := (REVMConfig{Tools: []string{"qiling"}, SampleSeconds: 20}).vmTimeout(); got != 3*time.Minute+(15+60+20+10)*time.Second {
		t.Errorf("vmTimeout with Qiling %s", got)
	}
}

func TestREVMVersionLineKeepsKVM(t *testing.T) {
	out := "pathos-revm 3.10.12; guest 3.10.12-1; strace 6.1; frida 17.30.2; qiling 1.4.6; kernel 6.12.120\n"
	line := revmVersionLine(out, "kvm yes")
	if !strings.HasPrefix(line, "pathos-revm 3.10.12; kvm yes;") {
		t.Errorf("kvm state must come second: %q", line)
	}
	if len(line) > 100 {
		t.Errorf("version line longer than 100 characters: %d", len(line))
	}
	// A long version drops the kernel, never a tool or the KVM state.
	if !strings.Contains(line, "qiling 1.4.6") {
		t.Errorf("a tool was dropped: %q", line)
	}
}

func TestREVMOutcome(t *testing.T) {
	cases := []struct {
		res  UntrustedResult
		code string
	}{
		{UntrustedResult{ExitCode: revmExitKVM, Log: []byte("PTH-REA-1013: /dev/kvm: no such file\n")}, "PTH-REA-1013"},
		{UntrustedResult{ExitCode: revmExitKVM}, "PTH-REA-1013"},
		{UntrustedResult{ExitCode: revmExitImage, Log: []byte("checksum differs")}, "PTH-REA-1014"},
		{UntrustedResult{ExitCode: revmExitVM}, "PTH-REA-1015"},
		{UntrustedResult{ExitCode: 1}, "PTH-REA-1015"},
		{UntrustedResult{ExitCode: -1, Signal: "killed"}, "PTH-REA-1015"},
		{UntrustedResult{TimedOut: true}, "PTH-REA-1004"},
		{UntrustedResult{ExitCode: 0}, "PTH-REA-1015"},
	}
	for _, c := range cases {
		err := revmOutcome(c.res, time.Minute)
		if err == nil || !strings.HasPrefix(err.Error(), c.code+":") {
			t.Errorf("%+v: got %v, want %s", c.res, err, c.code)
		}
	}
	if err := revmOutcome(UntrustedResult{OutputWritten: true}, time.Minute); err != nil {
		t.Errorf("success: %v", err)
	}
}

// Without the sandbox runner an artifact is never executed in the worker.
func TestREVMRunRefusesWithoutSandbox(t *testing.T) {
	_, err := revmTool{}.Run(context.Background(), RunInput{Target: &JobTarget{Kind: "artifact", SHA256: strings.Repeat("a", 64)}})
	if err == nil || !strings.Contains(err.Error(), "not executed") {
		t.Fatalf("got %v", err)
	}
}
