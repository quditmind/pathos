// Command pathos-worker is the scan worker agent embedded in worker images.
//
//	PATHOS_API_URL                  internal worker API, e.g. http://api:8081
//	PATHOS_WORKER_BOOTSTRAP_TOKEN   registration secret shared with the API
//	PATHOS_WORKER_NAME              stable worker name (default: hostname)
//	PATHOS_WORKER_FAMILY            worker family (default: core)
//	PATHOS_WORK_DIR / PATHOS_CACHE_DIR / PATHOS_RULES_DIRS
//	PATHOS_CLAMAV_ADDRESS           clamd host:port for the clamav scanner (optional)
//	PATHOS_SANDBOX_DIR              volume shared with the sandbox runner (optional;
//	                                tools that run repository code need it)
//
// `pathos-worker sandbox-runner` runs the sandbox runner instead: the
// process of the network-less sibling container that executes repository
// code for the worker (PATHOS_SANDBOX_DIR, default /sandbox). It needs no
// token. See internal/worker/sandbox.go.
//
// `pathos-worker clamd-gate` runs the ClamAV gate instead: a TCP proxy in
// front of clamd that forwards only INSTREAM, PING and VERSION
// (PATHOS_CLAMD_GATE_LISTEN, default :3310; PATHOS_CLAMD_GATE_BACKEND,
// default 127.0.0.1:3311). See internal/ingest/clamgate.go.
//
// `pathos-worker run-local -src DIR -out DIR -scanners k1,k2[,...]` runs
// scanners of this image on a local directory without an API (no token, no
// upload): each report is written to DIR/<key>.out and the outcomes to
// DIR/results.json. The benchmark harness (benchmarks/) uses it.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pathos/internal/ingest"
	"pathos/internal/platform/buildinfo"
	"pathos/internal/platform/logging"
	"pathos/internal/worker"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// prSetDumpable is PR_SET_DUMPABLE (linux/prctl.h).
const prSetDumpable = 4

func main() {
	// Hidden helper: starts a network: none tool in its own network
	// namespace (internal/worker/netns.go). Never returns.
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "__pathos-netns-") {
		worker.RunNetnsHelper(os.Args[1:])
	}
	if len(os.Args) == 2 && os.Args[1] == "clamd-gate" {
		os.Exit(clamdGate())
	}
	if len(os.Args) == 2 && os.Args[1] == "sandbox-runner" {
		log := logging.New(os.Stdout, env("PATHOS_LOG_LEVEL", "info")).With("service", "pathos-sandbox-runner")
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := worker.RunSandboxRunner(ctx, env(worker.SandboxDirEnv, "/sandbox"), log); err != nil {
			log.Error("sandbox runner stopped", "err", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "run-local" {
		os.Exit(runLocal(os.Args[2:]))
	}
	log := logging.New(os.Stdout, env("PATHOS_LOG_LEVEL", "info")).With("service", "pathos-worker", "version", buildinfo.Version, "commit", buildinfo.ShortCommit())
	token := os.Getenv("PATHOS_WORKER_BOOTSTRAP_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "PATHOS_WORKER_BOOTSTRAP_TOKEN is required")
		os.Exit(2)
	}
	// The registration secret must not leak into scanner processes. Unsetenv
	// only changes Go's copy of the environment: the original stays in
	// /proc/self/environ, which every scanner (same UID) could read, as it
	// could the worker's memory (its token). A non-dumpable process's /proc
	// files belong to root and it cannot be ptraced by its UID; the flag is
	// reset by execve, so the scanners themselves stay ordinary processes.
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "prctl(PR_SET_DUMPABLE, 0):", e)
		os.Exit(2)
	}
	os.Unsetenv("PATHOS_WORKER_BOOTSTRAP_TOKEN")
	host, _ := os.Hostname()
	cfg := worker.Config{
		APIURL:         env("PATHOS_API_URL", "http://api:8081"),
		BootstrapToken: token,
		Name:           env("PATHOS_WORKER_NAME", host),
		Family:         env("PATHOS_WORKER_FAMILY", "core"),
		Organization:   strings.TrimSpace(os.Getenv("PATHOS_WORKER_ORGANIZATION")),
		WorkDir:        env("PATHOS_WORK_DIR", "/work"),
		CacheDir:       env("PATHOS_CACHE_DIR", "/cache"),
		Offline:        env("PATHOS_OFFLINE", "false") == "true",
		PluginsDir:     env("PATHOS_SCANNER_PLUGINS_DIR", "/etc/pathos/scanners.d"),
		ToolsDir:       env("PATHOS_TOOLS_DIR", "/opt/pathos/tools.d"),
		ClamAVAddress:  strings.TrimSpace(os.Getenv("PATHOS_CLAMAV_ADDRESS")),
		SandboxDir:     strings.TrimSpace(os.Getenv(worker.SandboxDirEnv)),
		RulesDirs:      strings.Split(env("PATHOS_RULES_DIRS", "/opt/pathos/rules:/rules"), ":"),
		Version:        buildinfo.Version,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// One cache per organization and worker family (internal/worker/cacheowner.go).
	if err := worker.ClaimCache(cfg.CacheDir, cfg.Organization, cfg.Family); err != nil {
		log.Error("scanner cache refused: give every organization and worker family its own cache volume (docs/OPERATIONS.md)",
			"cache_dir", cfg.CacheDir, "err", err, "error_code", "PTH-WORK-1010")
		os.Exit(2)
	}
	worker.ConfigureNetIsolation(ctx, log)
	if err := worker.New(cfg, log).Run(ctx); err != nil && ctx.Err() == nil {
		log.Error("worker stopped", "err", err)
		os.Exit(1)
	}
}

// runLocal is `pathos-worker run-local`.
func runLocal(args []string) int {
	fs := flag.NewFlagSet("run-local", flag.ContinueOnError)
	src := fs.String("src", "", "directory to scan")
	out := fs.String("out", "", "directory for the reports and results.json")
	keys := fs.String("scanners", "", "comma-separated scanner keys")
	timeout := fs.Duration("timeout", 6*time.Hour, "timeout of the whole run")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *src == "" || *out == "" || *keys == "" {
		fmt.Fprintln(os.Stderr, "usage: pathos-worker run-local -src DIR -out DIR -scanners k1,k2")
		return 2
	}
	log := logging.New(os.Stderr, env("PATHOS_LOG_LEVEL", "info")).With("service", "pathos-worker-local")
	host, _ := os.Hostname()
	cfg := worker.Config{
		Name:          env("PATHOS_WORKER_NAME", host),
		Family:        env("PATHOS_WORKER_FAMILY", "core"),
		WorkDir:       env("PATHOS_WORK_DIR", "/work"),
		CacheDir:      env("PATHOS_CACHE_DIR", "/cache"),
		Offline:       env("PATHOS_OFFLINE", "false") == "true",
		PluginsDir:    env("PATHOS_SCANNER_PLUGINS_DIR", "/etc/pathos/scanners.d"),
		ToolsDir:      env("PATHOS_TOOLS_DIR", "/opt/pathos/tools.d"),
		ClamAVAddress: strings.TrimSpace(os.Getenv("PATHOS_CLAMAV_ADDRESS")),
		SandboxDir:    strings.TrimSpace(os.Getenv(worker.SandboxDirEnv)),
		RulesDirs:     strings.Split(env("PATHOS_RULES_DIRS", "/opt/pathos/rules:/rules"), ":"),
		Version:       buildinfo.Version,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	worker.ConfigureNetIsolation(ctx, log)
	results, err := worker.New(cfg, log).RunLocal(ctx, *src, *out, strings.Split(*keys, ","), *timeout)
	if err != nil {
		log.Error("local run failed", "err", err)
		return 1
	}
	for _, r := range results {
		fmt.Printf("%s\t%s\t%s\t%dms\t%s\n", r.Scanner, r.Version, r.Status, r.DurationMS, r.Error)
	}
	return 0
}

// clamdGate is `pathos-worker clamd-gate`.
func clamdGate() int {
	log := logging.New(os.Stdout, env("PATHOS_LOG_LEVEL", "info")).With("service", "pathos-clamd-gate")
	listen := env("PATHOS_CLAMD_GATE_LISTEN", ":3310")
	backend := env("PATHOS_CLAMD_GATE_BACKEND", "127.0.0.1:3311")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Error("clamd gate: listen", "addr", listen, "err", err)
		return 1
	}
	log.Info("clamd gate listening; forwarding INSTREAM, PING and VERSION only", "addr", listen, "backend", backend)
	g := &ingest.ClamGate{Backend: backend, Log: log}
	if err := g.Serve(ctx, ln); err != nil {
		log.Error("clamd gate stopped", "err", err)
		return 1
	}
	return 0
}
