package envcompat

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestApply(t *testing.T) {
	env := map[string]string{
		"PATHOS_MASTER_KEY":          "old-key",
		"PATHOS_DATABASE_URL":        "postgres://old",
		"GOVERNED_CODE_DATABASE_URL": "postgres://new",
		"PATHOS_DB_PASSWORD_FILE":    "/run/secrets/pw",
		"PATHOS_":                    "ignored",
		"OTHER":                      "x",
		"GOVERNED_CODE_EMPTY":        "",
		"PATHOS_EMPTY":               "from-old",
	}
	environ := func() []string {
		var out []string
		for k, v := range env {
			out = append(out, k+"="+v)
		}
		return out
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	set := func(k, v string) error { env[k] = v; return nil }

	r := apply(environ, lookup, set)
	if env["GOVERNED_CODE_MASTER_KEY"] != "old-key" || env["GOVERNED_CODE_DB_PASSWORD_FILE"] != "/run/secrets/pw" {
		t.Fatalf("aliases not applied: %v", env)
	}
	if env["GOVERNED_CODE_DATABASE_URL"] != "postgres://new" {
		t.Fatal("the new name must win")
	}
	if env["GOVERNED_CODE_EMPTY"] != "from-old" {
		t.Fatal("an empty new variable counts as unset")
	}
	if strings.Join(r.Aliased, ",") != "PATHOS_DB_PASSWORD_FILE,PATHOS_EMPTY,PATHOS_MASTER_KEY" {
		t.Fatalf("aliased = %v", r.Aliased)
	}
	if strings.Join(r.Shadowed, ",") != "PATHOS_DATABASE_URL" {
		t.Fatalf("shadowed = %v", r.Shadowed)
	}
	if !Legacy(func(k string) string { return env[k] }) {
		t.Fatal("legacy marker not set")
	}

	var buf bytes.Buffer
	r.Log(slog.New(slog.NewJSONHandler(&buf, nil)))
	out := buf.String()
	if !strings.Contains(out, Code) || strings.Contains(out, "old-key") || strings.Contains(out, "postgres://") {
		t.Fatalf("warning must carry the code and no values: %s", out)
	}
}

func TestApplyNothingToDo(t *testing.T) {
	env := map[string]string{"GOVERNED_CODE_MASTER_KEY": "k"}
	r := apply(func() []string { return []string{"GOVERNED_CODE_MASTER_KEY=k"} },
		func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		func(k, v string) error { env[k] = v; return nil })
	if len(r.Aliased)+len(r.Shadowed) != 0 || env[LegacyMarker] != "" {
		t.Fatalf("unexpected result %+v %v", r, env)
	}
	var buf bytes.Buffer
	r.Log(slog.New(slog.NewJSONHandler(&buf, nil)))
	if buf.Len() != 0 {
		t.Fatal("no warning expected")
	}
}
