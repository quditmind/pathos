// Package admission limits the expensive aggregate requests of the API
// (dashboard, executive report, posture, lifecycle overview, SBOM
// inventory, saved and preview reports): at most Concurrency of them run at
// a time per API process, a request that cannot get a slot within
// QueueWait is turned away with 503 GC-PLAT-1016 and Retry-After, and the
// database statements of an admitted request run with PostgreSQL's
// statement_timeout set to Timeout (a cancelled statement is answered with
// 503 GC-PLAT-1017 by httpx.WriteError). Cheap requests (lists, details,
// scans, the worker API) never wait for these slots, so a burst of
// dashboards cannot occupy every database connection.
package admission

import (
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"

	"governedcode/internal/platform/db"
	"governedcode/internal/platform/httpx"
)

// Config is the admission policy.
type Config struct {
	// Concurrency is the number of aggregate requests that run at a time
	// (0: unlimited).
	Concurrency int
	// QueueWait is how long a request waits for a slot before it is shed.
	QueueWait time.Duration
	// Timeout is the statement_timeout of the requests' database
	// statements (0: the server default).
	Timeout time.Duration
}

// Limiter applies a Config. A nil *Limiter admits everything unchanged.
type Limiter struct {
	cfg   Config
	slots chan struct{}
	log   *slog.Logger
	// Counters since start (also in the access log via error codes).
	admitted, shed atomic.Int64
}

// New returns a limiter, or nil when cfg limits nothing.
func New(cfg Config, log *slog.Logger) *Limiter {
	if cfg.Concurrency <= 0 && cfg.Timeout <= 0 {
		return nil
	}
	l := &Limiter{cfg: cfg, log: log}
	if cfg.Concurrency > 0 {
		l.slots = make(chan struct{}, cfg.Concurrency)
	}
	return l
}

// expensive lists the aggregate endpoints (method and path).
var expensive = []struct {
	method string
	path   *regexp.Regexp
}{
	{http.MethodGet, regexp.MustCompile(`^/api/v1/dashboard$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/v1/executive$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/v1/posture/(aggregate|applications|benchmark|coverage|unmanaged)$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/v1/lifecycle/overview$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/v1/sbom/components$`)},
	{http.MethodGet, regexp.MustCompile(`^/api/v1/reports/[^/]+/run$`)},
	{http.MethodPost, regexp.MustCompile(`^/api/v1/reports/preview$`)},
}

// Expensive reports whether r is one of the aggregate endpoints.
func Expensive(r *http.Request) bool {
	for _, e := range expensive {
		if r.Method == e.method && e.path.MatchString(r.URL.Path) {
			return true
		}
	}
	return false
}

// ErrBusy is the response of a shed request.
var ErrBusy = httpx.E(http.StatusServiceUnavailable, "aggregate_busy",
	"too many dashboards and reports are being computed; retry in a few seconds").WithDiag("GC-PLAT-1016")

// Middleware admits the aggregate requests to next; other requests pass
// through untouched.
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !Expensive(r) {
			next.ServeHTTP(w, r)
			return
		}
		if l.slots != nil {
			select {
			case l.slots <- struct{}{}:
			default:
				t := time.NewTimer(l.cfg.QueueWait)
				select {
				case l.slots <- struct{}{}:
					t.Stop()
				case <-t.C:
					l.shed.Add(1)
					retry := max(1, int(l.cfg.QueueWait.Seconds()))
					w.Header().Set("Retry-After", strconv.Itoa(retry))
					httpx.WriteError(w, r, l.log, ErrBusy)
					return
				case <-r.Context().Done():
					t.Stop()
					w.WriteHeader(499) // the client went away while waiting
					return
				}
			}
			defer func() { <-l.slots }()
		}
		l.admitted.Add(1)
		next.ServeHTTP(w, r.WithContext(db.WithStatementTimeout(r.Context(), l.cfg.Timeout)))
	})
}

// Stats returns the requests admitted and shed since start.
func (l *Limiter) Stats() (admitted, shed int64) {
	if l == nil {
		return 0, 0
	}
	return l.admitted.Load(), l.shed.Load()
}
