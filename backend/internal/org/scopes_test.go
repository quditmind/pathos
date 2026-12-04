package org

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"governedcode/internal/authz"
)

func TestScopesSQLIntersectsPermissions(t *testing.T) {
	orgID, repo := uuid.New(), uuid.New()
	p := &authz.Principal{OrganizationID: orgID, Grants: []authz.Grant{
		{Permission: authz.PermFindingsRead, Scope: authz.Scope{Type: authz.ScopeOrganization, ID: orgID}},
		{Permission: authz.PermFindingsExport, Scope: authz.Scope{Type: authz.ScopeRepository, ID: repo}},
	}}
	// Read org-wide AND export on one repository: only the export condition.
	cond, args := ScopesSQL(p, []authz.Permission{authz.PermFindingsRead, authz.PermFindingsExport}, "r.id", "r.business_unit_id", "r.country_id", 2)
	if cond == "true" || !strings.Contains(cond, "$2") || len(args) != 3 {
		t.Fatalf("cond %q args %v", cond, args)
	}
	if ids := args[0].([]uuid.UUID); len(ids) != 1 || ids[0] != repo {
		t.Errorf("repository ids %v", args[0])
	}
	// Both org-wide: no restriction.
	if c, a := ScopesSQL(p, []authz.Permission{authz.PermFindingsRead}, "r.id", "r.business_unit_id", "r.country_id", 2); c != "true" || len(a) != 0 {
		t.Errorf("org-wide: %q %v", c, a)
	}
	// A permission held nowhere: nothing matches.
	if c, _ := ScopesSQL(p, []authz.Permission{authz.PermFindingsRead, authz.PermSBOMRead}, "r.id", "r.business_unit_id", "r.country_id", 2); !strings.Contains(c, "false") {
		t.Errorf("missing permission: %q", c)
	}
	// Two scoped permissions: placeholders continue.
	p.Grants = append(p.Grants, authz.Grant{Permission: authz.PermSBOMRead, Scope: authz.Scope{Type: authz.ScopeRepository, ID: repo}})
	c, a := ScopesSQL(p, []authz.Permission{authz.PermFindingsExport, authz.PermSBOMRead}, "r.id", "r.business_unit_id", "r.country_id", 4)
	if !strings.Contains(c, "$4") || !strings.Contains(c, "$7") || !strings.Contains(c, " AND ") || len(a) != 6 {
		t.Errorf("two scoped: %q %d", c, len(a))
	}
	if c, _ := ScopesSQL(p, nil, "r.id", "r.business_unit_id", "r.country_id", 2); c != "false" {
		t.Errorf("no permissions: %q", c)
	}
}
