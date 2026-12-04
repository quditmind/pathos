package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingClamd records every byte it receives per connection and answers
// like clamd: one command per connection, then it closes.
type recordingClamd struct {
	mu       sync.Mutex
	received [][]byte
	ln       net.Listener
}

func newRecordingClamd(t *testing.T) *recordingClamd {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &recordingClamd{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *recordingClamd) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var got bytes.Buffer
	r := bufio.NewReader(io.TeeReader(c, &got))
	cmd, _ := r.ReadString(0)
	switch strings.TrimRight(cmd, "\x00") {
	case "zVERSION":
		_, _ = c.Write([]byte("ClamAV 1.5.0/1/test\x00"))
	case "zPING":
		_, _ = c.Write([]byte("PONG\x00"))
	case "zINSTREAM":
		var hdr [4]byte
		var body bytes.Buffer
		for {
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				break
			}
			n := binary.BigEndian.Uint32(hdr[:])
			if n == 0 {
				break
			}
			_, _ = io.CopyN(&body, r, int64(n))
		}
		if strings.Contains(body.String(), "EICAR") {
			_, _ = c.Write([]byte("stream: Eicar-Signature FOUND\x00"))
		} else {
			_, _ = c.Write([]byte("stream: OK\x00"))
		}
	default:
		_, _ = c.Write([]byte("UNKNOWN COMMAND\x00"))
	}
	// Give a misbehaving client time to send more (the gate must not).
	time.Sleep(50 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	rest, _ := io.ReadAll(r)
	_ = rest
	f.mu.Lock()
	f.received = append(f.received, got.Bytes())
	f.mu.Unlock()
}

func (f *recordingClamd) all() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte{}, f.received...)
}

func startGate(t *testing.T, backend string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = (&ClamGate{Backend: backend, IdleTimeout: 5 * time.Second}).Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

func TestClamGateForwardsStreamScans(t *testing.T) {
	f := newRecordingClamd(t)
	gate := startGate(t, f.ln.Addr().String())
	c := ClamAV{Address: gate, Timeout: 5 * time.Second}
	ctx := context.Background()
	v, err := c.Scan(ctx, strings.NewReader("hello world"))
	if err != nil || !v.Clean || !strings.HasPrefix(v.Engine, "ClamAV 1.5.0") {
		t.Fatalf("clean scan through the gate: %+v %v", v, err)
	}
	v, err = c.ScanStream(ctx, strings.NewReader("X5O EICAR test"))
	if err != nil || v.Clean || v.Signature != "Eicar-Signature" {
		t.Fatalf("infected scan through the gate: %+v %v", v, err)
	}
}

func TestClamGateRefusesOtherCommands(t *testing.T) {
	f := newRecordingClamd(t)
	gate := startGate(t, f.ln.Addr().String())
	for _, cmd := range []string{"zSHUTDOWN\x00", "nSHUTDOWN\n", "SHUTDOWN\n", "zRELOAD\x00", "zSCAN /etc/passwd\x00",
		"zCONTSCAN /\x00", "zIDSESSION\x00", "zVERSIONCOMMANDS\x00", "zFILDES\x00", "zPING extra\x00", "z" + strings.Repeat("A", 100) + "\x00"} {
		conn, err := net.Dial("tcp", gate)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = conn.Write([]byte(cmd))
		reply, _ := io.ReadAll(conn)
		_ = conn.Close()
		if !strings.HasPrefix(string(reply), "COMMAND REFUSED") {
			t.Errorf("%q: reply %q, want COMMAND REFUSED", cmd, reply)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if got := f.all(); len(got) != 0 {
		t.Fatalf("refused commands reached clamd: %q", got)
	}
}

// Nothing a client sends after the end of a stream reaches clamd.
func TestClamGateOneCommandPerConnection(t *testing.T) {
	f := newRecordingClamd(t)
	gate := startGate(t, f.ln.Addr().String())
	conn, err := net.Dial("tcp", gate)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var msg bytes.Buffer
	msg.WriteString("zINSTREAM\x00")
	_ = binary.Write(&msg, binary.BigEndian, uint32(5))
	msg.WriteString("hello")
	_ = binary.Write(&msg, binary.BigEndian, uint32(0))
	msg.WriteString("zSHUTDOWN\x00")
	_, _ = conn.Write(msg.Bytes())
	reply, _ := io.ReadAll(conn)
	if string(reply) != "stream: OK\x00" {
		t.Fatalf("reply %q", reply)
	}
	time.Sleep(200 * time.Millisecond)
	got := f.all()
	if len(got) != 1 {
		t.Fatalf("clamd saw %d connections", len(got))
	}
	if bytes.Contains(got[0], []byte("SHUTDOWN")) {
		t.Fatalf("data after the stream terminator reached clamd: %q", got[0])
	}
}

func TestReadClamCommand(t *testing.T) {
	for in, want := range map[string]string{"zINSTREAM\x00": "INSTREAM", "nPING\n": "PING", "zVERSION\x00rest": "VERSION"} {
		raw, name, err := readClamCommand(bufio.NewReader(strings.NewReader(in)))
		if err != nil || name != want || !strings.HasPrefix(in, string(raw)) {
			t.Errorf("%q: %q %q %v", in, raw, name, err)
		}
	}
	for _, in := range []string{"zSHUTDOWN\x00", "zscan\x00", "PING\n", "zSCAN /x\x00"} {
		if _, _, err := readClamCommand(bufio.NewReader(strings.NewReader(in))); !errors.Is(err, errClamRefused) {
			t.Errorf("%q: %v, want refusal", in, err)
		}
	}
}
