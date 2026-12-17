package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// ShapeRegistry is the per-role set of statement fingerprints (D39). In
// learn mode Learn adds and persists; in enforce mode it never adds.
type ShapeRegistry struct {
	mu     sync.Mutex
	mode   string
	path   string
	shapes map[string]map[string]bool
	max    int // entries over all roles; 0: no limit
	full   bool
	onFull func()
}

// SetMax caps the registry: once it holds max shapes, learn mode records no
// more (statements still run) and onFull is called for each one left out.
func (r *ShapeRegistry) SetMax(max int, onFull func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.max, r.onFull = max, onFull
}

func (r *ShapeRegistry) count() int {
	n := 0
	for _, m := range r.shapes {
		n += len(m)
	}
	return n
}

// OpenShapes loads path (a missing file is an empty registry; an empty path
// keeps the registry in memory only).
func OpenShapes(path, mode string) (*ShapeRegistry, error) {
	if mode != ShapesLearn && mode != ShapesEnforce {
		return nil, fmt.Errorf("shapes: mode %q is not learn or enforce", mode)
	}
	r := &ShapeRegistry{mode: mode, path: path, shapes: map[string]map[string]bool{}}
	if path == "" {
		return r, nil
	}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *ShapeRegistry) Mode() string { return r.mode }

// Known reports whether role has fingerprint fp.
func (r *ShapeRegistry) Known(role, fp string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.shapes[role][fp]
}

// Learn records fp for role and persists it before returning. It is a
// no-op in enforce mode.
func (r *ShapeRegistry) Learn(role, fp string) error {
	if r.mode != ShapesLearn {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shapes[role][fp] {
		return nil
	}
	if r.max > 0 && r.count() >= r.max {
		if !r.full {
			r.full = true
			slog.Warn("shape registry is full, new statement shapes are no longer learned", "max", r.max)
		}
		if r.onFull != nil {
			r.onFull()
		}
		return nil
	}
	r.add(role, fp)
	if r.path == "" {
		return nil
	}
	if err := r.persist(); err != nil {
		delete(r.shapes[role], fp)
		return err
	}
	return nil
}

func (r *ShapeRegistry) add(role, fp string) {
	m := r.shapes[role]
	if m == nil {
		m = map[string]bool{}
		r.shapes[role] = m
	}
	m[fp] = true
}

// reload merges the file into memory.
func (r *ShapeRegistry) reload() error {
	data, err := os.ReadFile(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("shapes: %w", err)
	}
	if len(data) > 0 {
		var file map[string][]string
		if err := json.Unmarshal(data, &file); err != nil {
			return fmt.Errorf("shapes: %s: %w", r.path, err)
		}
		for role, fps := range file {
			for _, fp := range fps {
				r.add(role, fp)
			}
		}
	}
	return nil
}

// persist writes the union of the file and memory atomically.
func (r *ShapeRegistry) persist() error {
	if err := r.reload(); err != nil {
		return err
	}
	out := make(map[string][]string, len(r.shapes))
	for role, m := range r.shapes {
		fps := make([]string, 0, len(m))
		for fp := range m {
			fps = append(fps, fp)
		}
		sort.Strings(fps)
		out[role] = fps
	}
	data, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.path), ".shapes-*")
	if err != nil {
		return fmt.Errorf("shapes: %w", err)
	}
	name := tmp.Name()
	_, werr := tmp.Write(append(data, '\n'))
	if werr == nil {
		werr = tmp.Chmod(0o644)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(name, r.path)
	}
	if werr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("shapes: %w", werr)
	}
	return nil
}
