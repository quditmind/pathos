package ingest

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"sync"
	"time"
)

// ClamGate is a TCP proxy in front of clamd that forwards only the
// commands Governed Code uses: INSTREAM (stream scan), PING and VERSION, with the
// z (NUL-terminated) or n (newline-terminated) prefix. clamd itself has no
// authentication and no way to disable commands: anyone who can reach its
// TCP port can stop it (SHUTDOWN), reload it (RELOAD), make it scan files
// of its own file system (SCAN, CONTSCAN, MULTISCAN, ALLMATCHSCAN) or open
// a session of several commands (IDSESSION). Behind the gate clamd listens
// on its loopback interface only (docker-compose.yml: the gate shares the
// clamav container's network namespace).
//
// One connection carries exactly one command. For INSTREAM the gate
// parses the chunk framing and stops forwarding at the terminating
// zero-length chunk, so nothing can follow the stream.
type ClamGate struct {
	Backend     string        // clamd host:port, e.g. 127.0.0.1:3311
	Log         *slog.Logger  // refused commands are logged (GC-WORK-1009)
	IdleTimeout time.Duration // per read or write; default 2 minutes
	MaxConns    int           // concurrent connections; default 64
}

// clamAllowed are the commands the gate forwards.
var clamAllowed = map[string]bool{"INSTREAM": true, "PING": true, "VERSION": true}

var clamCmdRe = regexp.MustCompile(`^[A-Z]{1,20}$`)

// maxClamCommand bounds the command line the gate reads.
const maxClamCommand = 64

var errClamRefused = errors.New("clamd command refused")

// readClamCommand reads one command ("zINSTREAM\x00", "nPING\n"). It
// returns the raw bytes to forward and the command name.
func readClamCommand(r *bufio.Reader) (raw []byte, name string, err error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return nil, "", err
	}
	var delim byte
	switch prefix {
	case 'z':
		delim = 0
	case 'n':
		delim = '\n'
	default:
		// Legacy commands without a prefix are not accepted.
		return nil, "", fmt.Errorf("%w: no z or n prefix", errClamRefused)
	}
	buf := make([]byte, 0, 16)
	for len(buf) < maxClamCommand {
		b, err := r.ReadByte()
		if err != nil {
			return nil, "", err
		}
		if b == delim {
			cmd := string(buf)
			if !clamCmdRe.MatchString(cmd) {
				return nil, sanitizeClamCmd(cmd), fmt.Errorf("%w: %q", errClamRefused, sanitizeClamCmd(cmd))
			}
			if !clamAllowed[cmd] {
				return nil, cmd, fmt.Errorf("%w: %s", errClamRefused, cmd)
			}
			return append(append([]byte{prefix}, buf...), delim), cmd, nil
		}
		buf = append(buf, b)
	}
	return nil, sanitizeClamCmd(string(buf)), fmt.Errorf("%w: command too long", errClamRefused)
}

// sanitizeClamCmd keeps the command word only (no arguments, which could
// be file paths) for the log.
func sanitizeClamCmd(s string) string {
	out := make([]byte, 0, 20)
	for i := 0; i < len(s) && len(out) < 20; i++ {
		c := s[i]
		if c < 'A' || c > 'Z' {
			break
		}
		out = append(out, c)
	}
	return string(out)
}

// Serve accepts connections on ln until ctx ends.
func (g *ClamGate) Serve(ctx context.Context, ln net.Listener) error {
	maxConns := g.MaxConns
	if maxConns <= 0 {
		maxConns = 64
	}
	sem := make(chan struct{}, maxConns)
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close() // over the connection limit
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			g.handle(ctx, c)
		}()
	}
}

func (g *ClamGate) idle() time.Duration {
	if g.IdleTimeout > 0 {
		return g.IdleTimeout
	}
	return 2 * time.Minute
}

// deadlineConn refreshes the deadline before every read and write.
type deadlineConn struct {
	net.Conn
	idle time.Duration
}

func (d deadlineConn) Read(p []byte) (int, error) {
	_ = d.Conn.SetReadDeadline(time.Now().Add(d.idle))
	return d.Conn.Read(p)
}

func (d deadlineConn) Write(p []byte) (int, error) {
	_ = d.Conn.SetWriteDeadline(time.Now().Add(d.idle))
	return d.Conn.Write(p)
}

func (g *ClamGate) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	client := deadlineConn{Conn: c, idle: g.idle()}
	r := bufio.NewReaderSize(client, 64<<10)
	raw, name, err := readClamCommand(r)
	if err != nil {
		if errors.Is(err, errClamRefused) {
			if g.Log != nil {
				g.Log.Warn("clamd gate refused a command", "command", name, "client", c.RemoteAddr().String(), "error_code", "GC-WORK-1009")
			}
			_, _ = client.Write([]byte("COMMAND REFUSED\x00"))
		}
		return
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	bc, err := d.DialContext(ctx, "tcp", g.Backend)
	if err != nil {
		if g.Log != nil {
			g.Log.Error("clamd gate: clamd unreachable", "backend", g.Backend, "err", err)
		}
		return
	}
	defer bc.Close()
	backend := deadlineConn{Conn: bc, idle: g.idle()}
	if _, err := backend.Write(raw); err != nil {
		return
	}
	// clamd -> client until clamd closes the connection.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(client, backend)
		_ = c.Close()
	}()
	if name == "INSTREAM" {
		if err := copyInstream(backend, r); err != nil {
			_ = bc.Close()
		}
	}
	// Nothing else is forwarded (one command per connection); clamd
	// closes the connection after its reply.
	<-done
}

// copyInstream forwards INSTREAM chunks (4-byte big-endian length, then
// the data) up to and including the zero-length terminator.
func copyInstream(dst io.Writer, src io.Reader) error {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			return err
		}
		if _, err := dst.Write(hdr[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 {
			return nil
		}
		if _, err := io.CopyN(dst, src, int64(n)); err != nil {
			return err
		}
	}
}
