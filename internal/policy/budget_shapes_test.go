package policy

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestBudgetTake(t *testing.T) {
	p, err := Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles:\n  app: {plaintext_budget: 3/min}\n  zero: {plaintext_budget: 0}\n  none: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(6000, 0)
	b := NewBudgets(p, func() time.Time { return clock })
	for i := 0; i < 3; i++ {
		if !b.Take("app") {
			t.Fatalf("take %d denied", i)
		}
	}
	if b.Take("app") {
		t.Fatal("over budget granted")
	}
	for _, r := range []string{"zero", "none", "missing", ""} {
		if b.Take(r) {
			t.Fatalf("role %q granted", r)
		}
	}
	clock = clock.Add(59 * time.Second)
	if b.Take("app") {
		t.Fatal("same window granted")
	}
	clock = clock.Add(time.Second)
	if !b.Take("app") {
		t.Fatal("new window denied")
	}
	var nb *Budgets
	if nb.Take("app") {
		t.Fatal("nil budgets granted")
	}
}

func TestBudgetShared(t *testing.T) {
	p, _ := Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles: {app: {plaintext_budget: 100}}\n"))
	clock := time.Unix(6000, 0)
	b := NewBudgets(p, func() time.Time { return clock })
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if b.Take("app") {
					mu.Lock()
					granted++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if granted != 100 {
		t.Fatalf("granted %d, want 100", granted)
	}
}

func TestShapesLearnPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shapes.json")
	r, err := OpenShapes(path, ShapesLearn)
	if err != nil {
		t.Fatal(err)
	}
	if r.Known("app", "a") {
		t.Fatal("empty registry knows a shape")
	}
	if err := r.Learn("app", "a"); err != nil {
		t.Fatal(err)
	}
	if err := r.Learn("app", "a"); err != nil {
		t.Fatal(err)
	}
	if !r.Known("app", "a") || r.Known("other", "a") {
		t.Fatal("learned shape not per role")
	}
	e, err := OpenShapes(path, ShapesEnforce)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Known("app", "a") || e.Known("app", "b") {
		t.Fatal("enforce did not load learned shapes")
	}
	if err := e.Learn("app", "b"); err != nil || e.Known("app", "b") {
		t.Fatal("enforce learned")
	}
	if err := r.Learn("app", "c"); err != nil {
		t.Fatal(err)
	}
	if e.Known("app", "c") {
		t.Fatal("enforce added a shape after start")
	}
	// a second learner merges instead of overwriting
	r2, err := OpenShapes(path, ShapesLearn)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Learn("app", "d"); err != nil {
		t.Fatal(err)
	}
	if err := r2.Learn("mailer", "x"); err != nil {
		t.Fatal(err)
	}
	f, _ := OpenShapes(path, ShapesEnforce)
	for _, fp := range []string{"a", "c", "d"} {
		if !f.Known("app", fp) {
			t.Fatalf("lost %s", fp)
		}
	}
	if !f.Known("mailer", "x") {
		t.Fatal("lost mailer shape")
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Fatalf("temp files left: %d", len(ents))
	}
}

func TestShapesOpen(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenShapes(filepath.Join(dir, "missing.json"), ShapesEnforce); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte("{"), 0o644)
	if _, err := OpenShapes(bad, ShapesLearn); err == nil {
		t.Fatal("bad file accepted")
	}
	if _, err := OpenShapes("", "other"); err == nil {
		t.Fatal("bad mode accepted")
	}
	m, err := OpenShapes("", ShapesLearn)
	if err != nil || m.Learn("app", "a") != nil || !m.Known("app", "a") {
		t.Fatal("memory registry")
	}
	ro := filepath.Join(dir, "ro")
	_ = os.Mkdir(ro, 0o500)
	r, err := OpenShapes(filepath.Join(ro, "s.json"), ShapesLearn)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := r.Learn("app", "a"); err == nil || r.Known("app", "a") {
			t.Fatal("persist failure not reported")
		}
	}
}

func TestShapesConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shapes.json")
	r, _ := OpenShapes(path, ShapesLearn)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = r.Learn("app", string(rune('a'+g))+string(rune('a'+i)))
				r.Known("app", "zz")
			}
		}(g)
	}
	wg.Wait()
	e, _ := OpenShapes(path, ShapesEnforce)
	if !e.Known("app", "dt") || !e.Known("app", "aa") {
		t.Fatal("concurrent learn lost shapes")
	}
}
