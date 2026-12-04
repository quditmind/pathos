package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pathos-revm/proto"
)

// The tests never kill by UID (killSample is replaced): supervise only
// kills its own child.
func init() { killSample = func() {} }

func command(t *testing.T, script string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Stdout = &bytes.Buffer{} // not a file: Wait also waits for the pipe, as in the guest
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	return cmd
}

func TestSuperviseExits(t *testing.T) {
	res, err := supervise(command(t, "exit 3"), limits{startup: 5, seconds: 5}, nil, nil)
	if err != nil || res.timedOut || res.exit != 3 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSuperviseTimeLimit(t *testing.T) {
	start := time.Now()
	called := false
	res, err := supervise(command(t, "exec sleep 30"), limits{startup: 0, seconds: 1}, nil, func() { called = true })
	if err != nil || !res.timedOut || res.notStarted || res.exit != -1 || !called {
		t.Fatalf("%+v %v called=%v", res, err, called)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestSuperviseStartupAllowance(t *testing.T) {
	dir := t.TempDir()
	flag := filepath.Join(dir, "ready")
	ready := func() bool { _, err := os.Stat(flag); return err == nil }

	// Never ready within the startup allowance: not started.
	res, err := supervise(command(t, "exec sleep 30"), limits{startup: 1, seconds: 30, ready: ready}, nil, nil)
	if err != nil || !res.timedOut || !res.notStarted {
		t.Fatalf("not ready: %+v %v", res, err)
	}

	// Slow start (2 s) within the allowance (5 s): the sample then gets its
	// full time limit (1 s) from the ready moment, not from the start.
	start := time.Now()
	res, err = supervise(command(t, "sleep 2; touch "+flag+"; exec sleep 30"), limits{startup: 5, seconds: 1, ready: ready}, nil, nil)
	if err != nil || !res.timedOut || res.notStarted {
		t.Fatalf("slow start: %+v %v", res, err)
	}
	if res.readyAfter < 1500*time.Millisecond || res.readyAfter > 4*time.Second {
		t.Fatalf("readyAfter %s", res.readyAfter)
	}
	if d := time.Since(start); d < 2800*time.Millisecond || d > 6*time.Second {
		t.Fatalf("slow start ran %s, want about ready+1 s", d)
	}
	_ = os.Remove(flag)

	// Ready and done in time: ok.
	res, err = supervise(command(t, "touch "+flag+"; sleep 0.5"), limits{startup: 5, seconds: 5, ready: ready}, nil, nil)
	if err != nil || res.timedOut || res.exit != 0 {
		t.Fatalf("in time: %+v %v", res, err)
	}
}

func TestSuperviseFinishedEarly(t *testing.T) {
	res, err := supervise(command(t, "exec sleep 30"), limits{startup: 0, seconds: 20}, func() bool { return true }, nil)
	if err != nil || res.timedOut || res.exit != 0 || res.stuck {
		t.Fatalf("%+v %v", res, err)
	}
}

// A killed tool whose children keep its output pipe open must not hold up
// the run: supervise gives up after the teardown and reports it.
func TestSuperviseStuckTool(t *testing.T) {
	old := teardown
	teardown = time.Second
	defer func() { teardown = old }()
	start := time.Now()
	res, err := supervise(command(t, "sleep 30 & sleep 30"), limits{startup: 0, seconds: 1}, nil, nil)
	if err != nil || !res.timedOut || !res.stuck {
		t.Fatalf("%+v %v", res, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
	if !strings.Contains(stuckNote(res), "did not exit") {
		t.Fatal(stuckNote(res))
	}
}

func TestToolSeconds(t *testing.T) {
	if s, ok := toolSeconds(proto.ToolQiling, 20, 10*time.Minute); !ok || s != 20 {
		t.Fatalf("plenty of time: %d %v", s, ok)
	}
	// 100 s left: 60 s startup + 10 s teardown leave 30 s, more than 20.
	if s, ok := toolSeconds(proto.ToolQiling, 60, 100*time.Second); !ok || s != 30 {
		t.Fatalf("shortened: %d %v", s, ok)
	}
	if _, ok := toolSeconds(proto.ToolQiling, 20, 70*time.Second); ok {
		t.Fatal("no time to start Qiling, but it would run")
	}
}

func TestGuestBudgetCoversEveryTool(t *testing.T) {
	tools := []string{proto.ToolStrace, proto.ToolFrida, proto.ToolQiling}
	b := proto.GuestBudgetSeconds(20, tools)
	if b != 15+(5+20+10)+(15+20+10)+(60+20+10) {
		t.Fatalf("budget %d", b)
	}
	// With the whole budget left after setup, every tool gets its full limit.
	left := time.Duration(b-proto.GuestSetupSeconds) * time.Second
	for _, tool := range tools {
		s, ok := toolSeconds(tool, 20, left)
		if !ok || s != 20 {
			t.Fatalf("%s: %d %v", tool, s, ok)
		}
		left -= time.Duration(proto.StartupSeconds(tool)+20+proto.ToolTeardownSeconds) * time.Second
	}
}

func TestPartialRuns(t *testing.T) {
	done := []proto.ToolRun{{Tool: proto.ToolStrace, Status: "skipped"}}
	got := partialRuns(done, []string{proto.ToolStrace, proto.ToolFrida, proto.ToolQiling}, proto.ToolFrida, time.Now().Add(-3*time.Second), 185)
	if len(got) != 3 || got[0].Status != "skipped" {
		t.Fatalf("%+v", got)
	}
	if got[1].Tool != proto.ToolFrida || got[1].Status != "timed_out" || got[1].DurationMS < 3000 || !strings.Contains(got[1].Note, "185 s") {
		t.Fatalf("running tool: %+v", got[1])
	}
	if got[2].Tool != proto.ToolQiling || got[2].Status != "skipped" || !strings.Contains(got[2].Note, "budget") {
		t.Fatalf("tool not reached: %+v", got[2])
	}
	if len(done) != 1 {
		t.Fatal("partialRuns changed its input")
	}
}

func TestCgroupLimit(t *testing.T) {
	// 2048 MB: 1/8 (256 MB) reserved; 400 MB: the 160 MB minimum.
	if got := cgroupLimit(2048 << 20); got != 1792<<20 {
		t.Fatalf("2048 MB: %d", got>>20)
	}
	if got := cgroupLimit(400 << 20); got != 240<<20 {
		t.Fatalf("400 MB: %d", got>>20)
	}
	if got := parseOOMKills("low 0\nhigh 0\nmax 12\noom 2\noom_kill 1\noom_group_kill 1\n"); got != 1 {
		t.Fatalf("oom_kill %d", got)
	}
}
