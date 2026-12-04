// Package strace turns `strace -f -ttt -qq` output into normalised events.
//
// The sample controls every string strace prints (file names, socket
// paths, argv), so the parser never splits on text the sample could forge:
// it walks each call's argument list tracking quoted strings (strace
// escapes quotes and control characters inside them) and bracket depth to
// find the end of the call, and only then reads the return value.
package strace

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"

	"pathos-revm/proto"
)

var lineRe = regexp.MustCompile(`^(\d+)\s+(\d+)\.(\d+)\s+(.*)$`)

var resumedRe = regexp.MustCompile(`^<\.\.\. ([a-z0-9_]+) resumed>\s?(.*)$`)

var nameRe = regexp.MustCompile(`^([a-z0-9_]+)\(`)

const maxArgs = 300

type pending struct {
	name, args string
	ts         int64
}

// Parse reads strace output and returns at most max events (truncated
// reports that more were seen). start is the Unix time in milliseconds the
// run started (t_ms is relative to it).
func Parse(r io.Reader, start int64, max int) (events []proto.Event, truncated bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	open := map[int]pending{}
	for sc.Scan() {
		m := lineRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		sec, _ := strconv.ParseInt(m[2], 10, 64)
		frac := (m[3] + "000")[:3]
		ms, _ := strconv.ParseInt(frac, 10, 64)
		ts := sec*1000 + ms
		rest := m[4]
		if strings.HasPrefix(rest, "+++") || strings.HasPrefix(rest, "---") {
			continue
		}
		var name, args, tail string
		if rm := resumedRe.FindStringSubmatch(rest); rm != nil {
			p, ok := open[pid]
			if !ok || p.name != rm[1] {
				continue
			}
			delete(open, pid)
			// The resumed part continues the argument list.
			full := p.name + "(" + p.args + rm[2]
			var ok2 bool
			name, args, tail, ok2 = splitCall(full)
			if !ok2 {
				continue
			}
			ts = p.ts
		} else {
			nm := nameRe.FindStringSubmatch(rest)
			if nm == nil {
				continue
			}
			if strings.HasSuffix(rest, "<unfinished ...>") {
				body := strings.TrimSuffix(rest, "<unfinished ...>")
				open[pid] = pending{name: nm[1], args: strings.TrimPrefix(body, nm[1]+"("), ts: ts}
				continue
			}
			var ok bool
			name, args, tail, ok = splitCall(rest)
			if !ok {
				continue
			}
		}
		if len(events) >= max {
			truncated = true
			continue
		}
		ev := proto.Event{Seq: len(events) + 1, TMS: max64(0, ts-start), Tool: proto.ToolStrace, PID: pid, Name: name}
		ev.Ret, ev.Errno = retval(tail)
		fill(&ev, args)
		events = append(events, ev)
	}
	return events, truncated
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// splitCall splits "name(args) = ret ..." at the parenthesis that closes
// the argument list, honouring quoted strings and nested brackets.
func splitCall(s string) (name, args, tail string, ok bool) {
	i := strings.IndexByte(s, '(')
	if i <= 0 {
		return "", "", "", false
	}
	name = s[:i]
	depth := 0
	inStr := false
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		if inStr {
			switch c {
			case '\\':
				j++
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				if c != ')' {
					return "", "", "", false
				}
				return name, s[i+1 : j], strings.TrimSpace(s[j+1:]), true
			}
			depth--
		}
	}
	return "", "", "", false
}

var retRe = regexp.MustCompile(`^=\s+(-?\d+|0x[0-9a-f]+|\?)(?:\s+([A-Z][A-Z0-9_]+))?`)

func retval(tail string) (ret, errno string) {
	m := retRe.FindStringSubmatch(tail)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

// splitArgs splits a top-level argument list at commas.
func splitArgs(s string) []string {
	var out []string
	depth, start := 0, 0
	inStr := false
	for j := 0; j < len(s); j++ {
		c := s[j]
		if inStr {
			switch c {
			case '\\':
				j++
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:j]))
				start = j + 1
			}
		}
	}
	if t := strings.TrimSpace(s[start:]); t != "" {
		out = append(out, t)
	}
	return out
}

// leadingQuoted returns the string literal at the start of s ("" if none).
func leadingQuoted(s string) string {
	if !strings.HasPrefix(s, "\"") {
		return ""
	}
	for j := 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return s[:j+1]
		}
	}
	return ""
}

// Unquote decodes a strace string literal ("..." with C escapes; a
// trailing ... after the quote means strace cut it).
func Unquote(s string) string {
	s = strings.TrimSuffix(s, "...")
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return ""
	}
	s = s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 8)
			b.WriteByte(byte(v))
			i = j - 1
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Calls whose first string argument is a path (after an optional dirfd).
var pathCalls = map[string]bool{"open": true, "openat": true, "openat2": true, "creat": true, "unlink": true, "unlinkat": true,
	"rename": true, "renameat": true, "renameat2": true, "mkdir": true, "mkdirat": true, "rmdir": true, "chmod": true,
	"fchmodat": true, "fchmodat2": true, "chown": true, "fchownat": true, "lchown": true, "link": true, "linkat": true,
	"symlink": true, "symlinkat": true, "truncate": true, "execve": true, "execveat": true, "mknod": true, "mknodat": true,
	"utimensat": true, "chdir": true, "chroot": true, "mount": true, "umount2": true, "pivot_root": true, "access": true,
	"faccessat": true, "faccessat2": true, "readlink": true, "readlinkat": true, "stat": true, "lstat": true, "newfstatat": true,
	"statx": true, "setxattr": true, "lsetxattr": true, "swapon": true}

var addrRe = regexp.MustCompile(`sin6?_port=htons\((\d+)\)`)
var inetRe = regexp.MustCompile(`inet_addr\("([0-9.]+)"\)`)
var inet6Re = regexp.MustCompile(`inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"`)
var famRe = regexp.MustCompile(`sa_family=(AF_[A-Z0-9]+)`)

func fill(ev *proto.Event, args string) {
	ev.Args = args
	if len(ev.Args) > maxArgs {
		ev.Args = ev.Args[:maxArgs] + "…"
	}
	parts := splitArgs(args)
	if pathCalls[ev.Name] {
		var strs []string
		for _, p := range parts {
			if strings.HasPrefix(p, "\"") {
				strs = append(strs, Unquote(p))
			}
		}
		if len(strs) > 0 {
			ev.Path = strs[0]
		}
		if len(strs) > 1 && ev.Name != "execve" && ev.Name != "execveat" && ev.Name != "mount" {
			ev.Path2 = strs[1]
		}
		if ev.Name == "mount" && len(strs) > 1 {
			ev.Path, ev.Path2 = strs[1], strs[0] // target, source
		}
		switch ev.Name {
		case "open", "creat":
			if len(parts) > 1 {
				ev.Flags = parts[1]
			}
			if ev.Name == "creat" {
				ev.Flags = "O_WRONLY|O_CREAT|O_TRUNC"
			}
		case "openat":
			if len(parts) > 2 {
				ev.Flags = parts[2]
			}
		case "openat2":
			if len(parts) > 2 {
				if i := strings.Index(parts[2], "flags="); i >= 0 {
					f := parts[2][i+6:]
					if j := strings.IndexAny(f, ",}"); j >= 0 {
						f = f[:j]
					}
					ev.Flags = f
				}
			}
		}
		return
	}
	switch ev.Name {
	case "connect", "bind", "sendto", "sendmsg":
		if m := famRe.FindStringSubmatch(args); m != nil {
			ev.Family = m[1]
		}
		port := ""
		if m := addrRe.FindStringSubmatch(args); m != nil {
			port = m[1]
		}
		switch {
		case inetRe.MatchString(args):
			ev.Addr = inetRe.FindStringSubmatch(args)[1] + ":" + port
		case inet6Re.MatchString(args):
			ev.Addr = "[" + inet6Re.FindStringSubmatch(args)[1] + "]:" + port
		case strings.Contains(args, "sun_path="):
			i := strings.Index(args, "sun_path=")
			ev.Path = Unquote(leadingQuoted(args[i+9:]))
		}
	case "socket":
		if len(parts) > 0 {
			ev.Family = parts[0]
		}
	case "ptrace", "prctl":
		if len(parts) > 0 {
			ev.Flags = parts[0]
		}
	case "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setfsuid", "setfsgid", "capset", "setgroups":
		ev.Flags = strings.Join(parts, ",")
		if len(ev.Flags) > 100 {
			ev.Flags = ev.Flags[:100]
		}
	}
}
