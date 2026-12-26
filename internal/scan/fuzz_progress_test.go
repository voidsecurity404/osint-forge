package scan

import (
	"sync"
	"testing"
)

// TestFuzzReportsSubProgress proves the fuzz source advances its own
// sub-progress (words probed / total) while it runs, so the scan bar does not
// sit frozen on "fuzz" for the whole wordlist.
func TestFuzzReportsSubProgress(t *testing.T) {
	l := newLab(t, nestedSite())

	var mu sync.Mutex
	var maxDone, lastTotal int
	l.c.SetProgress(func(done, total int) {
		mu.Lock()
		if done > maxDone {
			maxDone = done
		}
		lastTotal = total
		mu.Unlock()
	})

	// Recursion off: a single base, so the reported total is just the wordlist.
	l.run(FuzzSource{Cfg: recursionCfg(t, false)})

	mu.Lock()
	defer mu.Unlock()
	if lastTotal == 0 {
		t.Fatal("fuzz never reported sub-progress (SubTotal stayed 0)")
	}
	if maxDone == 0 {
		t.Fatal("fuzz reported a total but SubDone never advanced")
	}
	if maxDone > lastTotal {
		t.Fatalf("SubDone %d exceeded SubTotal %d", maxDone, lastTotal)
	}
}
