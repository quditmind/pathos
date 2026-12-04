package scans

import (
	"net/url"
	"testing"
)

func TestSummaryFromRollup(t *testing.T) {
	for q, want := range map[string]bool{
		"":                                       true,
		"status=all&severity=critical,high":      true,
		"repository_id=x&application_id=y&kev=1": true,
		"sort=risk&cursor=abc&limit=50":          true,
		"category=sca":                           false,
		"q=injection":                            false,
		"lifecycle=new":                          false,
		"sla=breached":                           false,
		"status=open&assignee=me":                false,
	} {
		v, _ := url.ParseQuery(q)
		if got := summaryFromRollup(v); got != want {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
}

func TestFindingAliasRewrite(t *testing.T) {
	for in, want := range map[string]string{
		"f.organization_id = $1":                     "v.organization_id = $1",
		"f.status IN ('open', 'in_progress')":        "v.status IN ('open', 'in_progress')",
		"(f.severity = ANY($3)) AND f.repository_id": "(v.severity = ANY($3)) AND v.repository_id",
		"r.archived_at IS NULL":                      "r.archived_at IS NULL",
		"(r.id = ANY($2::uuid[]) OR r.business_unit_id IN (WITH RECURSIVE d AS (SELECT id FROM business_units WHERE id = ANY($3::uuid[]) UNION ALL SELECT b.id FROM business_units b JOIN d ON b.parent_id = d.id) SELECT id FROM d))": "(r.id = ANY($2::uuid[]) OR r.business_unit_id IN (WITH RECURSIVE d AS (SELECT id FROM business_units WHERE id = ANY($3::uuid[]) UNION ALL SELECT b.id FROM business_units b JOIN d ON b.parent_id = d.id) SELECT id FROM d))",
		"lf.x = 1": "lf.x = 1",
	} {
		if got := findingAlias.ReplaceAllString(in, "${1}v."); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
