package history

import (
	"testing"

	"osint-forge/internal/graph"
)

func node(id string) *graph.Node { return &graph.Node{ID: id, Label: id} }

func TestDiffLastTwo(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	target := "example.com"

	first := graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1"), node("subdomain:a.example.com")}}
	if _, err := Save(target, first); err != nil {
		t.Fatal(err)
	}
	second := graph.Delta{Nodes: []*graph.Node{
		node("ip:1.1.1.1"),              // unchanged
		node("subdomain:b.example.com"), // added
		// a.example.com removed
	}}
	if _, err := Save(target, second); err != nil {
		t.Fatal(err)
	}

	diff, err := DiffLastTwo(target)
	if err != nil {
		t.Fatal(err)
	}
	if !diff.HasPrevious {
		t.Fatal("expected a previous snapshot")
	}
	if len(diff.Added) != 1 || diff.Added[0].ID != "subdomain:b.example.com" {
		t.Errorf("unexpected added: %+v", diff.Added)
	}
	if len(diff.Removed) != 1 || diff.Removed[0].ID != "subdomain:a.example.com" {
		t.Errorf("unexpected removed: %+v", diff.Removed)
	}
}

func TestDiffNoPrevious(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	diff, err := DiffLastTwo("fresh.example")
	if err != nil {
		t.Fatal(err)
	}
	if diff.HasPrevious {
		t.Error("expected no previous snapshot")
	}
}

// A stopped scan is listed (marked partial) but is never the baseline of the
// next comparison: its missing entities would come back as "new".
func TestPartialScanIsNotABaseline(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	target := "example.com"
	full := graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1"), node("subdomain:a.example.com"), node("subdomain:b.example.com")}}
	if _, err := Save(target, full); err != nil {
		t.Fatal(err)
	}
	partial := graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1")}, Partial: true}
	if _, err := Save(target, partial); err != nil {
		t.Fatal(err)
	}
	list, err := List(target)
	if err != nil || len(list) != 2 || !list[0].Partial || list[1].Partial {
		t.Fatalf("history must keep both, newest marked partial: %+v %v", list, err)
	}
	next := graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1"), node("subdomain:a.example.com"), node("subdomain:b.example.com"), node("subdomain:c.example.com")}}
	diff, err := DiffAgainstPrevious(target, next)
	if err != nil || !diff.HasPrevious {
		t.Fatalf("diff: %+v %v", diff, err)
	}
	if len(diff.Added) != 1 || diff.Added[0].ID != "subdomain:c.example.com" || len(diff.Removed) != 0 {
		t.Errorf("baseline must be the last complete scan: added=%v removed=%v", ids(diff.Added), ids(diff.Removed))
	}
}

func TestOnlyPartialScansMeansNoBaseline(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if _, err := Save("example.com", graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1")}, Partial: true}); err != nil {
		t.Fatal(err)
	}
	diff, _ := DiffAgainstPrevious("example.com", graph.Delta{Nodes: []*graph.Node{node("ip:1.1.1.1")}})
	if diff.HasPrevious {
		t.Error("a partial scan alone is no baseline")
	}
}

func ids(ns []*graph.Node) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.ID)
	}
	return out
}
