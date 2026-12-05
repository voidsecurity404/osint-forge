package project

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestParseScopeText(t *testing.T) {
	imp := ParseScope(`
# Programme X
*.example.com
https://api.example.org/v1/
shop.example.net:8443
10.20.0.0/16
192.0.2.10
!status.example.com
-*.corp.example.com
com.example.android   # mobile app id
Out of scope:
legacy.example.org
`)
	wantT := []string{"example.com", "api.example.org", "shop.example.net", "192.0.2.10"}
	if !slices.Equal(imp.Targets, wantT) {
		t.Errorf("targets = %v, want %v", imp.Targets, wantT)
	}
	for _, want := range []string{"example.com", "10.20.0.0/16", "!status.example.com", "!*.corp.example.com", "!legacy.example.org"} {
		if !slices.Contains(imp.Scope, want) {
			t.Errorf("scope lacks %q: %v", want, imp.Scope)
		}
	}
	if !slices.Contains(imp.Skipped, "com.example.android") {
		t.Errorf("app id should be skipped: %v", imp.Skipped)
	}
}

func TestParseScopeExcludedTargetNotScanned(t *testing.T) {
	imp := ParseScope("a.example.com\n!a.example.com\nb.example.com")
	if !slices.Equal(imp.Targets, []string{"b.example.com"}) {
		t.Fatalf("targets = %v", imp.Targets)
	}
}

func TestParseScopeH1CSV(t *testing.T) {
	csv := "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity\n" +
		"*.acme.com,WILDCARD,,true,true,,,,critical\n" +
		"\"api.acme.io,www.acme.io\",URL,,true,true,,,,critical\n" +
		"blog.acme.com,URL,third party,false,false,,,,none\n" +
		"com.acme.app,GOOGLE_PLAY_APP_ID,,true,true,,,,high\n"
	imp := ParseScope(csv)
	if !slices.Equal(imp.Targets, []string{"acme.com", "api.acme.io", "www.acme.io"}) {
		t.Errorf("targets = %v", imp.Targets)
	}
	if !slices.Contains(imp.Scope, "!blog.acme.com") {
		t.Errorf("ineligible asset must be excluded: %v", imp.Scope)
	}
	if len(imp.Skipped) != 1 {
		t.Errorf("skipped = %v", imp.Skipped)
	}
}

func TestStoreCRUD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "projects.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(Project{Name: "x", Targets: []string{"not a target!"}}); err == nil {
		t.Error("project without valid targets must be rejected")
	}
	p, err := s.Save(Project{Name: " Acme ", Targets: []string{"Acme.com", "acme.com", "1.2.3.4"}, Scope: []string{" !Status.acme.com "}})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == "" || p.Name != "Acme" || !slices.Equal(p.Targets, []string{"acme.com", "1.2.3.4"}) || p.Scope[0] != "!status.acme.com" {
		t.Fatalf("normalised project = %+v", p)
	}
	s2, err := Open(path) // persisted
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s2.Get(p.ID); !ok || got.Name != "Acme" {
		t.Fatalf("reload: %+v %v", got, ok)
	}
	p.Name = "Acme Corp"
	if _, err := s2.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := s2.Delete(p.ID); err != nil {
		t.Fatal(err)
	}
	if len(s2.List()) != 0 {
		t.Error("delete failed")
	}
}

func TestParseScopeSkipsNonAssetLineWhole(t *testing.T) {
	imp := ParseScope("example.com\nmobile app: com.example.android\napi.example.com (staging)")
	if !slices.Contains(imp.Skipped, "mobile app: com.example.android") {
		t.Errorf("a line without assets is one skipped entry: %v", imp.Skipped)
	}
	for _, s := range imp.Skipped {
		if s == "mobile" || s == "app:" {
			t.Errorf("line split into words: %v", imp.Skipped)
		}
	}
	if !slices.Contains(imp.Targets, "api.example.com") {
		t.Errorf("an asset with a note keeps its asset: %v", imp.Targets)
	}
}
