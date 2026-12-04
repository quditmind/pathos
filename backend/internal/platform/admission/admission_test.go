package admission

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"governedcode/internal/platform/db"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestExpensive(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/api/v1/dashboard", true},
		{"GET", "/api/v1/executive", true},
		{"GET", "/api/v1/posture/aggregate", true},
		{"GET", "/api/v1/posture/applications", true},
		{"GET", "/api/v1/posture/benchmark", true},
		{"GET", "/api/v1/posture/coverage", true},
		{"GET", "/api/v1/lifecycle/overview", true},
		{"GET", "/api/v1/sbom/components", true},
		{"GET", "/api/v1/reports/0190f0e2-0000-7000-8000-000000000001/run", true},
		{"POST", "/api/v1/reports/preview", true},
		{"GET", "/api/v1/findings", false},
		{"GET", "/api/v1/findings/summary", false},
		{"GET", "/api/v1/posture/blast-radius", false},
		{"GET", "/api/v1/reports", false},
		{"POST", "/api/v1/dashboard", false},
		{"GET", "/api/v1/dashboard/x", false},
	} {
		if got := Expensive(httptest.NewRequest(c.method, c.path, nil)); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func TestNewNilWhenUnlimited(t *testing.T) {
	if New(Config{}, quiet) != nil {
		t.Fatal("a config that limits nothing should give a nil limiter")
	}
	var l *Limiter
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/dashboard", nil))
	if rec.Code != 204 {
		t.Fatalf("nil limiter must pass requests through: %d", rec.Code)
	}
}

// TestShedsWhenBusy fills the only slot with a blocked request: a second
// aggregate request is shed with 503 GC-PLAT-1016 and Retry-After after
// the queue wait, a cheap request passes, and the slot is free again
// afterwards.
func TestShedsWhenBusy(t *testing.T) {
	l := New(Config{Concurrency: 1, QueueWait: 50 * time.Millisecond, Timeout: 5 * time.Second}, quiet)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var gotTimeout time.Duration
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/dashboard" {
			gotTimeout = db.StatementTimeout(r.Context())
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/dashboard", nil))
	}()
	<-started
	if gotTimeout != 5*time.Second {
		t.Fatalf("admitted request should carry the statement timeout, got %v", gotTimeout)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/executive", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("busy: %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	var body struct {
		Error struct {
			Code      string `json:"code"`
			ErrorCode string `json:"error_code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.ErrorCode != "GC-PLAT-1016" || body.Error.Code != "aggregate_busy" {
		t.Fatalf("busy body: %s", rec.Body.String())
	}

	cheap := httptest.NewRecorder()
	h.ServeHTTP(cheap, httptest.NewRequest("GET", "/api/v1/findings", nil))
	if cheap.Code != http.StatusOK {
		t.Fatalf("cheap requests must not wait for aggregate slots: %d", cheap.Code)
	}

	close(release)
	wg.Wait()
	again := httptest.NewRecorder()
	h.ServeHTTP(again, httptest.NewRequest("GET", "/api/v1/posture/aggregate", nil))
	if again.Code != http.StatusOK {
		t.Fatalf("slot should be free again: %d", again.Code)
	}
	if admitted, shed := l.Stats(); admitted != 2 || shed != 1 {
		t.Fatalf("stats admitted=%d shed=%d", admitted, shed)
	}
}

// TestQueuedRequestRuns: a request that finds the slot busy but gets it
// within the queue wait runs normally.
func TestQueuedRequestRuns(t *testing.T) {
	l := New(Config{Concurrency: 1, QueueWait: 2 * time.Second}, quiet)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("block") == "1" {
			started <- struct{}{}
			<-release
		}
		if db.StatementTimeout(r.Context()) != 0 {
			t.Error("no timeout configured, none expected")
		}
		w.WriteHeader(http.StatusOK)
	}))
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/dashboard?block=1", nil))
	<-started
	go func() { time.Sleep(50 * time.Millisecond); close(release) }()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/dashboard", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("queued request: %d %s", rec.Code, rec.Body.String())
	}
}
