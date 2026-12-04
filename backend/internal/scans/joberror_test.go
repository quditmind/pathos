package scans

import (
	"strings"
	"testing"
)

// Stored execution errors map to their catalogue codes, including the
// 2.2.x errors that carry the code in their text.
func TestJobErrorCode(t *testing.T) {
	cases := map[string]string{
		"":                                     "",
		"could not obtain clone credential: x": "GC-SCAN-1001",
		"worker lease expired twice":           "GC-SCAN-1002",
		MissingToolsMessage([]string{"gosec", "psalm"}):                                    "GC-SCAN-1101",
		"scanners failed: semgrep; " + MissingToolsMessage([]string{"gosec"}):              "GC-SCAN-1101",
		"clone failed: GC-ONB-1102: the server refused an anonymous clone; the repository": "GC-ONB-1102",
		"something else": "",
	}
	for msg, want := range cases {
		if got := JobErrorCode(msg); got != want {
			t.Errorf("%q: got %q, want %q", msg, got, want)
		}
	}
}

func TestMissingToolsMessageNamesKinds(t *testing.T) {
	msg := MissingToolsMessage([]string{"gosec", "psalm"})
	for _, tool := range []string{"gosec", "psalm"} {
		if strings.Contains(msg, tool) {
			t.Errorf("message names the tool %s: %s", tool, msg)
		}
	}
	if !strings.HasPrefix(msg, "GC-SCAN-1101: 2 check(s)") {
		t.Errorf("unexpected message: %s", msg)
	}
}
