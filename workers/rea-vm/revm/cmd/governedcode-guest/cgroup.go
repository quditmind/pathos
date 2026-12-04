package main

// The tools and the sample run in a memory cgroup whose limit is below
// the VM's RAM. A program that exhausts memory is then killed by the
// cgroup's OOM killer (the whole group: tool and sample) instead of
// pushing the guest into reclaim, where every process, PID 1 included,
// stalls on page faults and the VM never writes its result.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const cgroupRoot = "/run/cgroup"

var (
	sampleCgroupDir = filepath.Join(cgroupRoot, "sample")
	// sampleCgroup is the open cgroup directory (nil: no cgroup; the
	// tools then run without the memory limit).
	sampleCgroup *os.File
	// sampleMemMB is the cgroup's memory limit.
	sampleMemMB int64
)

// cgroupLimit is the memory left to the tools: the VM's RAM minus a
// reserve for the kernel, PID 1 and the page cache of the root file system.
func cgroupLimit(totalBytes int64) int64 {
	reserve := max(int64(160)<<20, totalBytes/8)
	return max(totalBytes-reserve, 64<<20)
}

func setupCgroup() error {
	if err := mount("cgroup2", cgroupRoot, "cgroup2", nodevsuid|syscall.MS_NOEXEC, ""); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"), []byte("+memory"), 0); err != nil {
		return fmt.Errorf("enable the memory controller: %w", err)
	}
	if err := os.Mkdir(sampleCgroupDir, 0o755); err != nil { // #nosec G301 -- inside the VM: a cgroup directory
		return err
	}
	total, err := memTotal()
	if err != nil {
		return err
	}
	limit := cgroupLimit(total)
	for name, v := range map[string]string{"memory.max": strconv.FormatInt(limit, 10), "memory.oom.group": "1"} {
		if err := os.WriteFile(filepath.Join(sampleCgroupDir, name), []byte(v), 0); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	f, err := os.Open(sampleCgroupDir) // #nosec G304 -- fixed path: the guest's own cgroup directory
	if err != nil {
		return err
	}
	sampleCgroup, sampleMemMB = f, limit>>20
	return nil
}

// inCgroup starts the process directly in the sample's cgroup.
func inCgroup(a *syscall.SysProcAttr) *syscall.SysProcAttr {
	if sampleCgroup != nil {
		a.UseCgroupFD, a.CgroupFD = true, int(sampleCgroup.Fd()) // #nosec G115 -- a file descriptor
	}
	return a
}

// killCgroup kills every process in the sample's cgroup.
func killCgroup() {
	if sampleCgroup != nil {
		_ = os.WriteFile(filepath.Join(sampleCgroupDir, "cgroup.kill"), []byte("1"), 0)
	}
}

// oomKills is the cgroup's count of OOM kills so far.
func oomKills() int {
	if sampleCgroup == nil {
		return 0
	}
	b, err := os.ReadFile(filepath.Join(sampleCgroupDir, "memory.events")) // #nosec G304 -- fixed path in the guest's cgroup
	if err != nil {
		return 0
	}
	return parseOOMKills(string(b))
}

func parseOOMKills(events string) int {
	sc := bufio.NewScanner(strings.NewReader(events))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "oom_kill "); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// oomNote tells that the run's processes were killed for memory.
func oomNote(before int) string {
	if n := oomKills() - before; n > 0 {
		return fmt.Sprintf("; out of memory: killed at the %d MB limit of the analysed programs", sampleMemMB)
	}
	return ""
}

func memTotal() (int64, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			f := strings.Fields(v)
			if len(f) >= 1 {
				kb, err := strconv.ParseInt(f[0], 10, 64)
				if err == nil {
					return kb << 10, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("no MemTotal in /proc/meminfo")
}
