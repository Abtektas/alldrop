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
	Secret  string   `json:"secret"`  // proves to this user's other runs that we are AllDrop; never sent
	Trusted []string `json:"trusted"` // shared by computers that belong together

	// How phones and guests connect: "plain", "encrypted", or "" before the
	// owner has chosen, which is encrypted too.
	Phones string `json:"phones,omitempty"`

	Name  string       `json:"name,omitempty"`  // that the owner chose for this computer
	Icons []personIcon `json:"icons,omitempty"` // made on the desktop

	// Where received files go: "" is AllDrop in the documents, "desktop" is
	// AllDrop on the desktop, and anything else a path.
	Folder string `json:"folder,omitempty"`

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
	old := len(s.Secret) == 32 && len(s.Trusted) > 0
	if len(s.Secret) != 32 {
		s.Secret = newID()
	}
	if len(s.Trusted) == 0 {
		s.Trusted = []string{newID()}
	}
	if !old {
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

func (s *store) setName(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Name != name {
		s.Name = name
		s.save()
	}
}

func (s *store) name(other string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Name != "" {
		return s.Name
	}
	return other
}

func (s *store) iconNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, i := range s.Icons {
		names = append(names, i.To)
	}
	return names
}

func (s *store) setPhones(how string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Phones = how
	s.save()
}

func (s *store) phones() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Phones
}
