package strace

import (
	"strings"
	"testing"
)

const sample = `101   1764806400.100000 execve("/work/sample", ["/work/sample"], 0x7ffd /* 5 vars */) = 0
101   1764806400.110000 openat(AT_FDCWD, "/etc/cron.d/pathos-revm-test", O_WRONLY|O_CREAT|O_TRUNC, 0644) = -1 EACCES (Permission denied)
101   1764806400.120000 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
101   1764806400.130000 setuid(0)               = -1 EPERM (Operation not permitted)
101   1764806400.140000 ptrace(PTRACE_TRACEME)  = -1 EPERM (Operation not permitted)
102   1764806400.150000 connect(4, {sa_family=AF_UNIX, sun_path="/run/x\") = 0"}, 110 <unfinished ...>
101   1764806400.151000 --- SIGCHLD {si_signo=SIGCHLD} ---
102   1764806400.160000 <... connect resumed>) = -1 ENOENT (No such file or directory)
101   1764806400.170000 openat(AT_FDCWD, "a\") = 0 openat(\"/etc/passwd", O_RDONLY) = 3
102   1764806400.180000 +++ exited with 0 +++
101   1764806400.190000 rename("/work/a", "/usr/bin/b") = -1 EACCES (Permission denied)
101   1764806400.200000 mount("none", "/mnt", "tmpfs", 0, NULL) = -1 EPERM (Operation not permitted)
garbage line
`

func TestParse(t *testing.T) {
	evs, trunc := Parse(strings.NewReader(sample), 1764806400000, 100)
	if trunc {
		t.Fatal("unexpected truncation")
	}
	if len(evs) != 9 {
		for _, e := range evs {
			t.Logf("%+v", e)
		}
		t.Fatalf("got %d events, want 9", len(evs))
	}
	if e := evs[1]; e.Name != "openat" || e.Path != "/etc/cron.d/pathos-revm-test" || e.Flags != "O_WRONLY|O_CREAT|O_TRUNC" ||
		e.Ret != "-1" || e.Errno != "EACCES" || e.TMS != 110 {
		t.Fatalf("openat: %+v", e)
	}
	if e := evs[2]; e.Family != "AF_INET" || e.Addr != "192.0.2.1:443" || e.Errno != "ENETUNREACH" {
		t.Fatalf("connect: %+v", e)
	}
	if e := evs[4]; e.Name != "ptrace" || e.Flags != "PTRACE_TRACEME" {
		t.Fatalf("ptrace: %+v", e)
	}
	// unfinished/resumed, with a socket path that looks like a return value
	if e := evs[5]; e.Name != "connect" || e.PID != 102 || e.Path != `/run/x") = 0` || e.Errno != "ENOENT" || e.TMS != 150 {
		t.Fatalf("resumed connect: %+v", e)
	}
	// a forged file name does not split the call
	if e := evs[6]; e.Path != `a") = 0 openat("/etc/passwd` || e.Flags != "O_RDONLY" || e.Ret != "3" {
		t.Fatalf("forged name: %+v", e)
	}
	if e := evs[7]; e.Path != "/work/a" || e.Path2 != "/usr/bin/b" {
		t.Fatalf("rename: %+v", e)
	}
	if e := evs[8]; e.Name != "mount" || e.Path != "/mnt" || e.Path2 != "none" {
		t.Fatalf("mount: %+v", e)
	}
	for i, e := range evs {
		if e.Seq != i+1 || e.Tool != "strace" {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
}

func TestParseLimit(t *testing.T) {
	evs, trunc := Parse(strings.NewReader(sample), 0, 3)
	if len(evs) != 3 || !trunc {
		t.Fatalf("limit: %d %v", len(evs), trunc)
	}
}

func TestUnquote(t *testing.T) {
	for in, want := range map[string]string{`"a\nb"`: "a\nb", `"\x41\102"`: "AB", `"cut"...`: "cut", `noquote`: ""} {
		if got := Unquote(in); got != want {
			t.Errorf("Unquote(%q) = %q, want %q", in, got, want)
		}
	}
}
