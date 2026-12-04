// Package envcompat keeps configurations written for PATHOS 3.x working
// after the rename to Governed Code (4.0): every PATHOS_<NAME> environment
// variable is an alias of GOVERNED_CODE_<NAME>. The new name wins when both
// are set. Aliases are deprecated; a warning with error code GC-PLAT-1401
// lists the old names (never the values) once per process.
package envcompat

import (
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
)

const (
	// LegacyPrefix is the PATHOS 3.x variable prefix.
	LegacyPrefix = "PATHOS_"
	// Prefix is the Governed Code variable prefix.
	Prefix = "GOVERNED_CODE_"
	// LegacyMarker is set (to "1") when at least one alias was applied, so
	// configuration defaults that changed with the rename (Keycloak realm
	// and client IDs, organization group prefix) keep their 3.x values.
	LegacyMarker = "GOVERNED_CODE_COMPAT_LEGACY_ENV"
	// Code is the error catalogue code of the deprecation warning.
	Code = "GC-PLAT-1401"
)

// Result lists what Apply did. Names only: values are secrets.
type Result struct {
	// Aliased: PATHOS_ names copied to their GOVERNED_CODE_ name.
	Aliased []string
	// Shadowed: PATHOS_ names ignored because the new name is also set.
	Shadowed []string
}

var (
	once   sync.Once
	result Result
)

// Apply copies PATHOS_* variables to GOVERNED_CODE_* (once per process) and
// returns what it did. Safe to call more than once.
func Apply() Result {
	once.Do(func() { result = apply(os.Environ, os.LookupEnv, os.Setenv) })
	return result
}

func apply(environ func() []string, lookup func(string) (string, bool), set func(string, string) error) Result {
	var r Result
	for _, kv := range environ() {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, LegacyPrefix) || len(name) == len(LegacyPrefix) {
			continue
		}
		newName := Prefix + strings.TrimPrefix(name, LegacyPrefix)
		if cur, set := lookup(newName); set && cur != "" {
			r.Shadowed = append(r.Shadowed, name)
			continue
		}
		if err := set(newName, val); err == nil {
			r.Aliased = append(r.Aliased, name)
		}
	}
	if len(r.Aliased) > 0 {
		_ = set(LegacyMarker, "1")
	}
	sort.Strings(r.Aliased)
	sort.Strings(r.Shadowed)
	return r
}

// Legacy reports whether the configuration came (at least partly) from
// PATHOS_* variables.
func Legacy(getenv func(string) string) bool { return getenv(LegacyMarker) == "1" }

// Log writes one deprecation warning when aliases were used.
func (r Result) Log(log *slog.Logger) {
	if len(r.Aliased) == 0 && len(r.Shadowed) == 0 {
		return
	}
	log.Warn("deprecated PATHOS_* settings: rename them to GOVERNED_CODE_* (docs/UPGRADING-4.0.md); the old names stop working in a later release",
		"error_code", Code, "aliased", r.Aliased, "ignored_because_new_name_is_set", r.Shadowed)
}

// LogOnce applies the aliases (if not done yet) and logs the warning.
func LogOnce(log *slog.Logger) { Apply().Log(log) }
