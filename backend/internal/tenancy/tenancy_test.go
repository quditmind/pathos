package tenancy

import (
	"slices"
	"testing"
)

func TestSlugsFromClaim(t *testing.T) {
	cases := []struct {
		name   string
		claim  any
		prefix string
		want   []string
	}{
		{"keycloak group paths", []any{"/governedcode/acme", "/governedcode/globex", "/other/x", "/governedcode/Bad Slug"}, "/governedcode/", []string{"acme", "globex"}},
		{"single string", "/governedcode/acme", "/governedcode/", []string{"acme"}},
		{"plain slugs without prefix", []any{"acme", "globex", "acme"}, "-", []string{"acme", "globex"}},
		{"empty prefix", []string{"acme"}, "", []string{"acme"}},
		{"missing claim", nil, "/governedcode/", nil},
		{"wrong type", 42, "/governedcode/", nil},
		{"nested path is not a slug", []any{"/governedcode/acme/team"}, "/governedcode/", nil},
		{"case folded", []any{"/governedcode/ACME"}, "/governedcode/", []string{"acme"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SlugsFromClaim(c.claim, c.prefix); !slices.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
	many := make([]any, 500)
	for i := range many {
		many[i] = "/governedcode/o" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
	}
	if n := len(SlugsFromClaim(many, "/governedcode/")); n > 100 {
		t.Fatalf("claim mapping must be bounded, got %d", n)
	}
}

func TestValidSlug(t *testing.T) {
	for s, ok := range map[string]bool{"acme": true, "acme-eu-1": true, "": false, "Acme": false, "a_b": false, "../x": false} {
		if ValidSlug(s) != ok {
			t.Errorf("ValidSlug(%q) = %v", s, !ok)
		}
	}
}
