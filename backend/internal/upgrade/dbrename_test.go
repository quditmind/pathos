package upgrade

import "testing"

func TestRewriteDefinition(t *testing.T) {
	in := `CREATE OR REPLACE FUNCTION public.pathos_apply_app_grants()
 RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  EXECUTE 'GRANT SELECT ON ' || t || ' TO pathos_app';
  actor := NULLIF(current_setting('pathos.actor', true), '')::uuid;
  PERFORM pathos_enable_tenant_rls(t);
  IF NEW.tool NOT IN ('pathos-reach', 'govulncheck') THEN RAISE EXCEPTION 'PATHOS: bad tool'; END IF;
END $function$`
	want := `CREATE OR REPLACE FUNCTION public.governedcode_apply_app_grants()
 RETURNS void LANGUAGE plpgsql AS $function$
BEGIN
  EXECUTE 'GRANT SELECT ON ' || t || ' TO governedcode_app';
  actor := NULLIF(current_setting('governedcode.actor', true), '')::uuid;
  PERFORM governedcode_enable_tenant_rls(t);
  IF NEW.tool NOT IN ('pathos-reach', 'govulncheck') THEN RAISE EXCEPTION 'PATHOS: bad tool'; END IF;
END $function$`
	if got := RewriteDefinition(in); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if RewriteDefinition(want) != want {
		t.Fatal("rewriting must be idempotent")
	}
}

func TestTargetFromURL(t *testing.T) {
	tg, err := TargetFromURL("postgres://governedcode_owner:pw@postgres:5432/governedcode?sslmode=disable", "apppw")
	if err != nil {
		t.Fatal(err)
	}
	if tg.Database != "governedcode" || tg.OwnerRole != "governedcode_owner" || tg.OwnerPassword != "pw" || tg.AppRole != "governedcode_app" || tg.AppPassword != "apppw" {
		t.Fatalf("%+v", tg)
	}
	if legacyName(tg.OwnerRole) != "pathos_owner" || legacyName(tg.Database) != "pathos" || legacyName("custom") != "" {
		t.Fatal("legacy names")
	}
	if _, err := TargetFromURL("postgres://postgres:5432/x", ""); err == nil {
		t.Fatal("a URL without a role must be refused")
	}
}
