package rea

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
)

// Behaviour rules of the sandbox tier (Governed Code 3.1 M11). They run in the
// API on the sanitised trace, never in the guest (the guest is untrusted
// once the artifact ran in it). Every observed call is classified into at
// most one category; calls of one rule are grouped into one behaviour, a
// proposal a person creates as a finding (needs_review) or dismisses.
// Evidence is "observed" (runtime: the trace events) and, when the static
// analysis (M10) of the same artifact contains the import or string that
// explains the behaviour, "verified" (binary offset).

// Behaviour categories.
const (
	CatNetwork   = "network"
	CatFileWrite = "file_write"
	CatPersist   = "persistence"
	CatPrivilege = "privilege"
	CatAntiDebug = "anti_debug"
	CatTamper    = "sandbox_tamper"
	CatProcess   = "process"
)

// The sample's working directory inside the VM.
const dynWorkDir = "/work"

type dynRule struct {
	ID, Category, Title, Severity string
	CWE                           []string
	// Imports in the static analysis that explain the behaviour.
	Imports []string
	explain string
}

var dynRules = map[string]dynRule{
	"rea.dynamic.network.connect": {ID: "rea.dynamic.network.connect", Category: CatNetwork, Severity: "medium",
		Title:   "Outbound network connection attempt at run time",
		Imports: []string{"connect", "socket", "sendto", "sendmsg", "getaddrinfo", "gethostbyname", "curl_easy_perform", "SSL_connect"},
		explain: "The artifact tried to open network connections while it ran in the analysis VM."},
	"rea.dynamic.network.dns": {ID: "rea.dynamic.network.dns", Category: CatNetwork, Severity: "low",
		Title:   "Name resolution at run time",
		Imports: []string{"getaddrinfo", "gethostbyname", "res_query", "res_search"},
		explain: "The artifact tried to resolve host names while it ran in the analysis VM."},
	"rea.dynamic.network.listen": {ID: "rea.dynamic.network.listen", Category: CatNetwork, Severity: "low",
		Title:   "Listening socket on a non-loopback address at run time",
		Imports: []string{"bind", "listen", "accept"},
		explain: "The artifact bound a socket to a non-loopback address while it ran in the analysis VM."},
	"rea.dynamic.file.write_outside": {ID: "rea.dynamic.file.write_outside", Category: CatFileWrite, Severity: "medium",
		Title:   "File writes outside the working directory at run time",
		Imports: []string{"open", "open64", "openat", "fopen", "creat", "rename", "unlink"},
		explain: "The artifact wrote (or tried to write, rename or delete) files outside its working directory while it ran in the analysis VM."},
	"rea.dynamic.file.write_tmp": {ID: "rea.dynamic.file.write_tmp", Category: CatFileWrite, Severity: "info",
		Title:   "Temporary files written at run time",
		explain: "The artifact wrote files in the temporary directory while it ran in the analysis VM."},
	"rea.dynamic.persistence": {ID: "rea.dynamic.persistence", Category: CatPersist, Severity: "high", CWE: []string{"CWE-912"},
		Title:   "Persistence attempt at run time (start-up, scheduler, shell or account files)",
		explain: "The artifact wrote (or tried to write) files that make a program start again or grant access later: scheduled tasks, service units, shell start-up files, SSH keys, the dynamic loader's preload list or account files."},
	"rea.dynamic.privilege.change": {ID: "rea.dynamic.privilege.change", Category: CatPrivilege, Severity: "medium", CWE: []string{"CWE-250"},
		Title:   "Privilege change at run time",
		Imports: []string{"setuid", "setgid", "seteuid", "setegid", "setreuid", "setresuid", "setresgid", "capset", "setgroups"},
		explain: "The artifact tried to change its user, group or capabilities, or ran a privilege-raising program, while it ran in the analysis VM."},
	"rea.dynamic.anti_debug": {ID: "rea.dynamic.anti_debug", Category: CatAntiDebug, Severity: "medium",
		Title:   "Anti-debugging behaviour at run time",
		Imports: []string{"ptrace", "prctl"},
		explain: "The artifact checked for or blocked debuggers (ptrace(PTRACE_TRACEME), making itself non-dumpable) while it ran in the analysis VM."},
	"rea.dynamic.sandbox_tamper": {ID: "rea.dynamic.sandbox_tamper", Category: CatTamper, Severity: "high",
		Title:   "Attempt to change the system or leave the sandbox at run time",
		Imports: []string{"mount", "umount2", "chroot", "pivot_root", "unshare", "setns", "init_module", "finit_module", "kexec_load"},
		explain: "The artifact tried to mount file systems, change namespaces or its root directory, load kernel modules, or reach virtual-machine or container devices while it ran in the analysis VM."},
	"rea.dynamic.process.exec": {ID: "rea.dynamic.process.exec", Category: CatProcess, Severity: "info",
		Title:   "Programs started at run time",
		Imports: []string{"execve", "execv", "execvp", "execl", "system", "popen", "posix_spawn"},
		explain: "The artifact started other programs while it ran in the analysis VM."},
}

var persistenceRe = regexp.MustCompile(`^/etc/cron(tab|\.d|\.daily|\.hourly|\.weekly|\.monthly)?(/|$)|^/var/spool/cron(/|$)|` +
	`^/etc/systemd/|^/(usr/)?lib/systemd/system/|/\.config/systemd/|/\.config/autostart/|^/etc/xdg/autostart/|` +
	`^/etc/init\.d/|^/etc/rc\.local$|^/etc/rc[0-6S]\.d/|^/etc/profile(\.d/|$)|^/etc/bash\.bashrc$|` +
	`/\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile)$|/\.ssh/authorized_keys2?$|^/etc/ld\.so\.preload$|` +
	`^/etc/(passwd|shadow|group|gshadow|sudoers)$|^/etc/sudoers\.d/`)

var tamperPathRe = regexp.MustCompile(`^/dev/(vd[a-z]|sd[a-z]|nvme|kvm|mem$|kmem$|port$)|^/sys/|^/proc/sys/|^/proc/sysrq-trigger$|` +
	`^/boot/|docker\.sock$|containerd\.sock$`)

var tamperCalls = map[string]bool{"mount": true, "umount2": true, "chroot": true, "pivot_root": true, "unshare": true, "setns": true,
	"init_module": true, "finit_module": true, "delete_module": true, "kexec_load": true, "reboot": true, "bpf": true, "swapon": true}

var privCalls = map[string]bool{"setuid": true, "setgid": true, "seteuid": true, "setegid": true, "setreuid": true, "setregid": true,
	"setresuid": true, "setresgid": true, "setfsuid": true, "setfsgid": true, "capset": true, "setgroups": true}

var privPrograms = map[string]bool{"su": true, "sudo": true, "pkexec": true, "doas": true, "passwd": true, "chsh": true, "newgrp": true}

var execCalls = map[string]bool{"execve": true, "execveat": true, "execv": true, "execvp": true, "system": true, "popen": true}

// writeCalls modify their path; open-like calls only with write flags.
var writeCalls = map[string]bool{"creat": true, "unlink": true, "unlinkat": true, "rename": true, "renameat": true, "renameat2": true,
	"mkdir": true, "mkdirat": true, "rmdir": true, "chmod": true, "fchmodat": true, "fchmodat2": true, "chown": true, "fchownat": true,
	"lchown": true, "link": true, "linkat": true, "symlink": true, "symlinkat": true, "truncate": true, "mknod": true, "mknodat": true,
	"setxattr": true, "lsetxattr": true}

var openCalls = map[string]bool{"open": true, "open64": true, "openat": true, "openat64": true, "openat2": true, "fopen": true}

var harmlessWrites = map[string]bool{"/dev/null": true, "/dev/tty": true, "/dev/zero": true, "/dev/full": true, "/dev/random": true,
	"/dev/urandom": true, "/dev/stdout": true, "/dev/stderr": true}

func writeFlags(f string) bool {
	for _, w := range []string{"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"} {
		if strings.Contains(f, w) {
			return true
		}
	}
	return false
}

// absPath resolves a path the sample used against its working directory.
func absPath(p string) string {
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = dynWorkDir + "/" + p
	}
	return path.Clean(p)
}

func inWorkDir(p string) bool { return p == dynWorkDir || strings.HasPrefix(p, dynWorkDir+"/") }

// writtenPaths are the paths a call modifies (empty for reads).
func writtenPaths(e DynEvent) []string {
	switch {
	case openCalls[e.Name]:
		if !writeFlags(e.Flags) {
			return nil
		}
		return []string{absPath(e.Path)}
	case writeCalls[e.Name]:
		var out []string
		for _, p := range []string{e.Path, e.Path2} {
			if p != "" {
				out = append(out, absPath(p))
			}
		}
		if e.Name == "symlink" || e.Name == "symlinkat" || e.Name == "link" || e.Name == "linkat" {
			// Only the new name is written.
			if len(out) == 2 {
				out = out[1:]
			}
		}
		return out
	}
	return nil
}

func loopback(addr string) bool {
	return strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "[::1]") || strings.HasPrefix(addr, "[0:0:0:0:0:0:0:1]")
}

func port(addr string) string {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return ""
	}
	return addr[i+1:]
}

func firstArgZero(flags string) bool {
	for _, p := range strings.Split(flags, ",") {
		if strings.TrimSpace(p) == "0" {
			return true
		}
	}
	return false
}

// classify returns the rule an event matches ("" for none) and the
// subject that groups and describes it (an address, a path, a call).
func classify(e DynEvent, first bool) (rule, subject string) {
	switch {
	case tamperCalls[e.Name]:
		s := e.Name
		if e.Path != "" {
			s += " " + e.Path
		}
		return "rea.dynamic.sandbox_tamper", s
	case privCalls[e.Name]:
		return "rea.dynamic.privilege.change", e.Name + "(" + e.Flags + ")"
	case e.Name == "ptrace" && (e.Flags == "PTRACE_TRACEME" || e.Flags == "PTRACE_ATTACH" || e.Flags == "PTRACE_SEIZE"):
		return "rea.dynamic.anti_debug", "ptrace(" + e.Flags + ")"
	case e.Name == "prctl" && e.Flags == "PR_SET_DUMPABLE":
		return "rea.dynamic.anti_debug", "prctl(PR_SET_DUMPABLE)"
	case e.Name == "getaddrinfo":
		return "rea.dynamic.network.dns", text(e.Args, 120)
	case e.Name == "connect" || e.Name == "sendto" || e.Name == "sendmsg":
		switch {
		case e.Family == "AF_UNIX" && tamperPathRe.MatchString(e.Path):
			return "rea.dynamic.sandbox_tamper", "connect " + e.Path
		case (e.Family == "AF_INET" || e.Family == "AF_INET6") && e.Addr != "" && !loopback(e.Addr):
			if port(e.Addr) == "53" {
				return "rea.dynamic.network.dns", e.Addr
			}
			return "rea.dynamic.network.connect", e.Addr
		}
	case e.Name == "bind":
		if (e.Family == "AF_INET" || e.Family == "AF_INET6") && e.Addr != "" && !loopback(e.Addr) {
			return "rea.dynamic.network.listen", e.Addr
		}
	case e.Name == "socket" && (strings.Contains(e.Family, "AF_VSOCK") || strings.Contains(e.Family, "AF_PACKET")):
		return "rea.dynamic.sandbox_tamper", "socket " + e.Family
	case execCalls[e.Name]:
		if first {
			return "", ""
		}
		base := path.Base(e.Path)
		if privPrograms[base] {
			return "rea.dynamic.privilege.change", "exec " + e.Path
		}
		s := e.Path
		if s == "" {
			s = text(e.Args, 120)
		}
		return "rea.dynamic.process.exec", s
	}
	for _, p := range writtenPaths(e) {
		switch {
		case p == "" || inWorkDir(p) || harmlessWrites[p] || strings.HasPrefix(p, "/proc/self/") || strings.HasPrefix(p, "/dev/pts/"):
			continue
		case tamperPathRe.MatchString(p):
			return "rea.dynamic.sandbox_tamper", "write " + p
		case persistenceRe.MatchString(p) || persistenceRe.MatchString(strings.TrimPrefix(p, "/home/sample")):
			return "rea.dynamic.persistence", p
		case p == "/tmp" || strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/dev/shm/"):
			return "rea.dynamic.file.write_tmp", p
		default:
			return "rea.dynamic.file.write_outside", p
		}
	}
	return "", ""
}

// StaticFacts are the imports and strings of the static analysis of the
// same artifact, for verified evidence.
type StaticFacts struct {
	AnalysisID uuid.UUID
	// Imports by name: the file offset of the import.
	Imports map[string]int64
	// Strings by text: the file offset of the string.
	Strings map[string]int64
}

// BehaviourDraft is a behaviour before it is stored.
type BehaviourDraft struct {
	Category    string
	RuleID      string
	Title       string
	Description string
	Severity    string
	CWE         []string
	Seqs        []int
	Evidence    []EvidenceItem
	Static      bool
}

func outcome(e DynEvent) string {
	switch {
	case e.Errno != "":
		return e.Errno
	case e.Ret != "":
		return "returned " + e.Ret
	}
	return "observed"
}

// Classify sets each event's category and groups the events into
// behaviours, linked to the static analysis when its facts explain them.
func Classify(events []DynEvent, st *StaticFacts) []BehaviourDraft {
	type group struct {
		seqs     []int
		subjects map[string][]string // subject → outcomes
		order    []string
		toRoot   bool
	}
	groups := map[string]*group{}
	firstExec := map[string]bool{}
	for i := range events {
		e := &events[i]
		first := false
		if execCalls[e.Name] && strings.HasPrefix(absPath(e.Path), dynWorkDir+"/") && !firstExec[e.Tool] {
			// The launch of the sample itself.
			firstExec[e.Tool], first = true, true
		}
		rule, subject := classify(*e, first)
		if rule == "" {
			continue
		}
		e.Category = dynRules[rule].Category
		g := groups[rule]
		if g == nil {
			g = &group{subjects: map[string][]string{}}
			groups[rule] = g
		}
		if len(g.seqs) < 50 {
			g.seqs = append(g.seqs, e.Seq)
		}
		if _, ok := g.subjects[subject]; !ok {
			g.order = append(g.order, subject)
		}
		o := e.Tool + ": " + outcome(*e)
		if !slices.Contains(g.subjects[subject], o) {
			g.subjects[subject] = append(g.subjects[subject], o)
		}
		if rule == "rea.dynamic.privilege.change" && privCalls[e.Name] && firstArgZero(e.Flags) {
			g.toRoot = true
		}
	}
	rules := make([]string, 0, len(groups))
	for r := range groups {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool {
		a, b := dynRules[rules[i]], dynRules[rules[j]]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) < sevRank(b.Severity)
		}
		return a.ID < b.ID
	})
	byseq := map[int]DynEvent{}
	for _, e := range events {
		byseq[e.Seq] = e
	}
	out := make([]BehaviourDraft, 0, len(rules))
	for _, id := range rules {
		r, g := dynRules[id], groups[id]
		b := BehaviourDraft{Category: r.Category, RuleID: r.ID, Title: r.Title, Severity: r.Severity, CWE: r.CWE, Seqs: g.seqs}
		if g.toRoot {
			b.Severity = "high"
		}
		var desc strings.Builder
		desc.WriteString(r.explain)
		fmt.Fprintf(&desc, "\n\nObserved (%d):", len(g.order))
		for i, s := range g.order {
			if i == 15 {
				fmt.Fprintf(&desc, "\n- … and %d more", len(g.order)-15)
				break
			}
			fmt.Fprintf(&desc, "\n- %s (%s)", s, strings.Join(g.subjects[s], ", "))
		}
		if r.Category == CatNetwork {
			desc.WriteString("\n\nThe analysis VM has no network unless egress was explicitly allowed for the run, so connection attempts normally fail; they show what the program tries to do when it runs.")
		}
		for i, seq := range g.seqs {
			if i == 10 {
				break
			}
			e := byseq[seq]
			what := e.Name
			switch {
			case e.Addr != "":
				what += " " + e.Addr
			case e.Path != "":
				what += " " + e.Path
			case e.Flags != "":
				what += " " + e.Flags
			}
			b.Evidence = append(b.Evidence, EvidenceItem{Evidence: "observed", Kind: "runtime", Ref: fmt.Sprintf("trace:%d", seq),
				Detail: text(e.Tool+": "+what+" → "+outcome(e), 500)})
		}
		if st != nil {
			n := 0
			for _, imp := range r.Imports {
				if off, ok := st.Imports[imp]; ok && n < 5 {
					b.Evidence = append(b.Evidence, EvidenceItem{Evidence: "verified", Kind: "binary", Ref: hexRef(off),
						Detail: "static analysis: imports " + imp})
					n++
				}
			}
			for _, s := range g.order {
				cand := strings.TrimPrefix(strings.TrimPrefix(s, "write "), "connect ")
				if host, _, ok := strings.Cut(cand, ":"); ok && r.Category == CatNetwork {
					cand = strings.Trim(host, "[]")
				}
				if off, ok := st.Strings[cand]; ok && n < 8 {
					b.Evidence = append(b.Evidence, EvidenceItem{Evidence: "verified", Kind: "binary", Ref: hexRef(off),
						Detail: text("static analysis: string "+cand, 500)})
					n++
				}
			}
			if n > 0 {
				b.Static = true
				desc.WriteString("\n\nThe static analysis of the same artifact contains what explains this behaviour (verified evidence below).")
			}
		}
		b.Description = text(desc.String(), 8000)
		out = append(out, b)
	}
	return out
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

// staticCandidates are the import names and strings worth looking up in
// the static analysis for these events.
func staticCandidates(events []DynEvent) (imports, strs []string) {
	seen := map[string]bool{}
	for _, r := range dynRules {
		for _, i := range r.Imports {
			if !seen[i] {
				seen[i] = true
				imports = append(imports, i)
			}
		}
	}
	ss := map[string]bool{}
	for _, e := range events {
		if e.Category == "" {
			continue
		}
		for _, p := range []string{e.Path, e.Path2} {
			if p != "" && !ss[p] && len(ss) < 500 {
				ss[p] = true
				strs = append(strs, p)
			}
		}
		if e.Addr != "" {
			host := e.Addr
			if h, _, ok := strings.Cut(strings.TrimPrefix(host, "["), "]"); ok {
				host = h
			} else if i := strings.LastIndexByte(host, ':'); i > 0 {
				host = host[:i]
			}
			if !ss[host] && len(ss) < 500 {
				ss[host] = true
				strs = append(strs, host)
			}
		}
	}
	return imports, strs
}
