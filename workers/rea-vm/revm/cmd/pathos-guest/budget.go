package main

// Time limits inside the VM. The guest enforces every limit itself and
// always writes a result before the launcher's deadline:
//
//   - each tool gets a startup allowance (proto.StartupSeconds) before the
//     sample's time limit starts; a tool that reports when it is ready
//     (Qiling: after its imports and loading the program) gets the full
//     sample time limit from that moment;
//   - a killed tool gets ToolTeardownSeconds to exit; one that does not
//     (stuck in the kernel) is left behind and the run goes on;
//   - a watchdog writes the result at the end of the guest's whole budget
//     (proto.GuestConfig.BudgetSeconds, counted from the guest's start)
//     whatever the main path is doing: the tool that was running is
//     recorded as timed_out, the ones that did not run as skipped.

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"pathos-revm/proto"
)

// limits of one tool run.
type limits struct {
	startup, seconds int
	// ready reports that the tool has started the sample; nil means the
	// run is bounded by startup+seconds from its start.
	ready func() bool
}

type superviseResult struct {
	exit       int
	timedOut   bool
	notStarted bool // timed out before ready()
	stuck      bool // did not exit within the teardown after the kill
	readyAfter time.Duration
}

// guestStart is when PID 1 started: the guest's budget counts from here.
var guestStart = time.Now()

// resultReserve is kept back from the budget to write the result.
const resultReserve = 5 * time.Second

// killSample kills every process of the sample's user (a variable so the
// unit tests run supervise without killing anything of the test's user).
var killSample = killSampleProcs

// teardown bounds the wait for a killed tool.
var teardown = time.Duration(proto.ToolTeardownSeconds) * time.Second

// supervise runs cmd within lim. finished (optional) reports that the
// tool's work is done although the tool has not exited (frida-inject stays
// attached); onTimeout runs once at the time limit, before the kill.
func supervise(cmd *exec.Cmd, lim limits, finished func() bool, onTimeout func()) (superviseResult, error) {
	res := superviseResult{exit: -1}
	if err := cmd.Start(); err != nil {
		return res, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	start := time.Now()
	var readyAt time.Time
	limit := func() time.Time {
		switch {
		case lim.ready == nil:
			return start.Add(time.Duration(lim.startup+lim.seconds) * time.Second)
		case readyAt.IsZero():
			return start.Add(time.Duration(lim.startup) * time.Second)
		default:
			return readyAt.Add(time.Duration(lim.seconds) * time.Second)
		}
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	idle := 0
	exited, finishedEarly := false, false
wait:
	for {
		select {
		case <-done:
			exited = true
			break wait
		case now := <-tick.C:
			if lim.ready != nil && readyAt.IsZero() && lim.ready() {
				readyAt = now
				res.readyAfter = now.Sub(start)
			}
			if finished != nil {
				if finished() {
					idle++
				} else {
					idle = 0
				}
				// Done for half a second: stop the tool, not a timeout.
				if idle >= 5 {
					finishedEarly = true
					break wait
				}
			}
			if now.After(limit()) {
				res.timedOut = true
				res.notStarted = lim.ready != nil && readyAt.IsZero()
				if onTimeout != nil {
					onTimeout()
				}
				break wait
			}
		}
	}
	if !exited {
		// Kill, then wait at most the teardown: a process stuck in the
		// kernel must not hold up the result.
		end := time.Now().Add(teardown)
		for !exited {
			killSample()
			_ = cmd.Process.Kill()
			select {
			case <-done:
				exited = true
			case <-time.After(200 * time.Millisecond):
				if time.Now().After(end) {
					res.stuck = true
					return res, nil
				}
			}
		}
	}
	killSample()
	switch {
	case finishedEarly:
		res.exit = 0
	case res.timedOut:
		res.exit = -1
	case cmd.ProcessState != nil:
		res.exit = cmd.ProcessState.ExitCode()
	}
	return res, nil
}

// toolSeconds fits a tool's sample time limit into what is left of the
// guest's budget (left, after the result reserve). ok is false when the
// tool cannot even start in time.
func toolSeconds(tool string, sampleSeconds int, left time.Duration) (int, bool) {
	fixed := proto.StartupSeconds(tool) + proto.ToolTeardownSeconds
	avail := int(left/time.Second) - fixed
	if avail < 1 {
		return 0, false
	}
	return min(sampleSeconds, avail), true
}

// partialRuns completes the tool runs when the guest's budget ran out:
// the tool that was running is timed_out, the ones not reached skipped.
func partialRuns(runs []proto.ToolRun, tools []string, current string, currentStart time.Time, budget int) []proto.ToolRun {
	have := map[string]bool{}
	for _, r := range runs {
		have[r.Tool] = true
	}
	out := append([]proto.ToolRun(nil), runs...)
	for _, t := range tools {
		if have[t] {
			continue
		}
		if t == current {
			out = append(out, proto.ToolRun{Tool: t, Status: "timed_out", ExitCode: -1, DurationMS: time.Since(currentStart).Milliseconds(),
				Note: fmt.Sprintf("the guest's run budget (%d s) ran out while this tool was running; its events are not in the result", budget)})
			continue
		}
		out = append(out, proto.ToolRun{Tool: t, Status: "skipped", Note: fmt.Sprintf("not run: the guest's run budget (%d s) ran out", budget)})
	}
	return out
}

// guestState is what the watchdog needs to write a partial result.
type guestState struct {
	mu           sync.Mutex
	doc          *proto.GuestDoc
	out          *tail
	tools        []string
	current      string
	currentStart time.Time
	budget       int
	once         sync.Once
}

var state guestState

// setCurrent records the tool that is running ("" between tools).
func (s *guestState) setCurrent(tool string) {
	s.mu.Lock()
	s.current, s.currentStart = tool, time.Now()
	s.mu.Unlock()
}

// startWatchdog writes the partial result at the end of the budget.
func (s *guestState) startWatchdog(deadline time.Time) {
	time.AfterFunc(time.Until(deadline), func() {
		s.mu.Lock()
		logf("run budget of %d s used up (running: %q); writing a partial result", s.budget, s.current)
		s.doc.Runs = partialRuns(s.doc.Runs, s.tools, s.current, s.currentStart, s.budget)
		s.doc.Partial = true
		if s.out != nil {
			s.doc.Output = s.out.String()
		}
		s.mu.Unlock()
		s.finish(nil)
	})
}

// finish writes the result once and ends the VM. It never returns.
func (s *guestState) finish(err error) {
	s.once.Do(func() {
		s.mu.Lock() // held until the VM ends: nothing changes the document any more
		if err != nil {
			s.doc.Error = err.Error()
			logf("error: %v", err)
		}
		logf("writing the result")
		if werr := writeResult(s.doc); werr != nil {
			logf("cannot write the result: %v", werr)
		} else {
			logf("result written")
		}
		syscall.Sync()
		// QEMU runs with -no-reboot: a restart ends the VM.
		_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	})
	select {}
}
