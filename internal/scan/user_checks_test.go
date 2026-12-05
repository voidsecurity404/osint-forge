package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadUserTemplates(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "good.json", `[{"id":"my-admin","name":"Админка","severity":"high","path":"/my-admin",
	  "matchers":[{"type":"status","status":[200]},{"type":"regex","regex":["(?i)admin panel"]}]}]`)
	writeFile(t, dir, "single.json", `{"id":"one","name":"One","severity":"low","path":"/x","matchers":[{"type":"word","words":["x"]}]}`)
	writeFile(t, dir, "offhost.json", `[{"id":"evil","name":"E","severity":"low","path":"http://other.org/","matchers":[{"type":"status","status":[200]}]}]`)
	writeFile(t, dir, "badre.json", `[{"id":"re","name":"R","severity":"low","path":"/r","matchers":[{"type":"regex","regex":["("]}]}]`)
	writeFile(t, dir, "broken.json", `{not json`)
	writeFile(t, dir, "notes.txt", `ignored`)

	ts, problems := LoadUserTemplates(dir)
	if len(ts) != 2 {
		t.Fatalf("want 2 valid templates, got %d: %+v", len(ts), ts)
	}
	for _, x := range ts {
		if !x.Custom {
			t.Errorf("%s not marked custom", x.ID)
		}
	}
	if len(problems) != 3 {
		t.Fatalf("want 3 problems (off-host path, bad regex, broken JSON), got %v", problems)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"offhost.json", "badre.json", "broken.json"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problem for %s not reported: %s", want, joined)
		}
	}
}

func TestUserTemplateOverridesBuiltin(t *testing.T) {
	builtin := builtinTemplates()
	if len(builtin) == 0 {
		t.Skip("no builtin templates")
	}
	id := builtin[0].ID
	dir := t.TempDir()
	writeFile(t, dir, "o.json", `[{"id":"`+id+`","name":"Override","severity":"info","path":"/o","matchers":[{"type":"status","status":[200]}]}]`)
	all, problems := allTemplates(dir)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	n := 0
	for _, x := range all {
		if x.ID == id {
			n++
			if x.Name != "Override" {
				t.Errorf("builtin %s not overridden", id)
			}
		}
	}
	if n != 1 || len(all) != len(builtin) {
		t.Errorf("id %s present %d times; total %d vs builtin %d", id, n, len(all), len(builtin))
	}
}

func TestMissingUserDirIsFine(t *testing.T) {
	ts, problems := LoadUserTemplates(filepath.Join(t.TempDir(), "nope"))
	if ts != nil || problems != nil {
		t.Fatalf("%v %v", ts, problems)
	}
}
