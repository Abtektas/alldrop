package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// store holds this computer's secrets, in a folder only its user can read.
type store struct {
	Local   string   `json:"local"`   // lets the owner's browser in without a code
	Trusted []string `json:"trusted"` // shared by computers that belong together

	path string
	mu   sync.Mutex
}

// configPath returns "" if there is no place to save; AllDrop then works, but
// forgets everything when it stops.
func configPath(name string) string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	dir = filepath.Join(dir, "alldrop")
	if os.MkdirAll(dir, 0o700) != nil {
		return ""
	}
	return filepath.Join(dir, name)
}

func openStore(path string) *store {
	s := &store{path: path}
	if data, err := os.ReadFile(path); err == nil {
		json.Unmarshal(data, s)
	}
	if len(s.Local) != 32 || len(s.Trusted) == 0 {
		s.Local, s.Trusted = newID(), []string{newID()}
		s.save()
	}
	return s
}

// save replaces the file in one step. The caller holds s.mu or is alone.
func (s *store) save() {
	if s.path == "" {
		return
	}
	data, _ := json.Marshal(s)
	if os.WriteFile(s.path+".new", data, 0o600) == nil {
		os.Rename(s.path+".new", s.path)
	}
}

func (s *store) keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Trusted)
}

func (s *store) trust(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, k := range keys {
		if len(k) == 32 && !slices.Contains(s.Trusted, k) && len(s.Trusted) < maxKeys {
			s.Trusted, changed = append(s.Trusted, k), true
		}
	}
	if changed {
		s.save()
	}
}
