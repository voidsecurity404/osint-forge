// Package project groups several targets under one engagement with a shared,
// explicit scope (including out-of-scope exclusions), so a whole bug-bounty
// programme or pentest can be queued and scanned in one go.
package project

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
)

// Project is one engagement.
type Project struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Targets []string  `json:"targets"` // domains / IPs to scan
	Scope   []string  `json:"scope"`   // extra scope: domains, CIDRs, "!exclusions"
	Consent bool      `json:"consent"` // the user asserted authorization for active probing
	Notes   string    `json:"notes,omitempty"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}

// Normalize trims, lower-cases and de-duplicates targets and scope, and drops
// invalid targets.
func (p *Project) Normalize() {
	p.Name = strings.TrimSpace(p.Name)
	seen := map[string]bool{}
	var ts []string
	for _, t := range p.Targets {
		pt := core.ParseTarget(t)
		if !pt.Valid {
			continue
		}
		l := pt.Domain
		if l == "" {
			l = pt.IP
		}
		if !seen[l] {
			seen[l] = true
			ts = append(ts, l)
		}
	}
	p.Targets = ts
	seen = map[string]bool{}
	var sc []string
	for _, s := range p.Scope {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			sc = append(sc, s)
		}
	}
	p.Scope = sc
}

// Store persists projects as one JSON file.
type Store struct {
	mu   sync.Mutex
	path string
	m    map[string]*Project
}

// Open loads (or creates) the store at path.
func Open(path string) (*Store, error) {
	s := &Store{path: path, m: map[string]*Project{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var list []*Project
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, p := range list {
		s.m[p.ID] = p
	}
	return s, nil
}

// DefaultPath is projects.json in the config directory.
func DefaultPath() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "projects.json"), nil
}

func (s *Store) saveLocked() error {
	list := make([]*Project, 0, len(s.m))
	for _, p := range s.m {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// List returns all projects, oldest first.
func (s *Store) List() []Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Project, 0, len(s.m))
	for _, p := range s.m {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Get returns one project.
func (s *Store) Get(id string) (Project, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return Project{}, false
	}
	return *p, true
}

// Save creates (empty ID) or updates a project.
func (s *Store) Save(p Project) (Project, error) {
	p.Normalize()
	if p.Name == "" {
		return Project{}, errors.New("укажите название проекта")
	}
	if len(p.Targets) == 0 {
		return Project{}, errors.New("в проекте нет ни одной корректной цели")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if p.ID == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		p.ID = hex.EncodeToString(b)
		p.Created = now
	} else if old, ok := s.m[p.ID]; ok {
		p.Created = old.Created
	} else {
		return Project{}, errors.New("проект не найден")
	}
	p.Updated = now
	s.m[p.ID] = &p
	return p, s.saveLocked()
}

// Delete removes a project.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return s.saveLocked()
}
