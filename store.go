package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

const maxPeople = 50

// person is another computer that was connected once. The page keeps showing it
// while it is away.
type person struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Addr string `json:"addr,omitempty"` // where it last hosted, if this computer was its member
}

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
	Folder string   `json:"folder,omitempty"`
	People []person `json:"people,omitempty"` // computers that belong together with this one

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
	data, err := os.ReadFile(path)
	for i := 0; i < 10 && err != nil && path != "" && !errors.Is(err, fs.ErrNotExist); i++ {
		time.Sleep(100 * time.Millisecond) // another program, such as a virus scanner, may hold it
		data, err = os.ReadFile(path)
	}
	switch {
	case err == nil && json.Unmarshal(data, s) != nil:
		os.Rename(path, path+".damaged")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		s.path = "" // never replace keys that could not be read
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
	f, err := os.OpenFile(s.path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	_, err = f.Write(data)
	// On the disk before it replaces the old file, or a power cut could empty it.
	if errors.Join(err, f.Sync(), f.Close()) == nil {
		os.Rename(s.path+".new", s.path)
	}
}

// computer is a lasting public ID. Unlike the name, the owner cannot change it.
func (s *store) computer() string { return prove([]byte(s.Secret), "computer", [32]byte{}, "")[:32] }

func (s *store) people() []person {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.People)
}

// remember keeps the computers that are connected now, for as long as AllDrop
// is used. It writes only when something changed.
func (s *store) remember(people []person) {
	self := s.computer()
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, p := range people {
		p.Name = shortName(p.Name)
		if len(p.ID) != 32 || p.ID == self {
			continue
		}
		i := slices.IndexFunc(s.People, func(o person) bool { return o.ID == p.ID })
		if i < 0 {
			if len(s.People) < maxPeople {
				s.People, changed = append(s.People, p), true
			}
			continue
		}
		if p.Addr == "" {
			p.Addr = s.People[i].Addr
		}
		if s.People[i] != p {
			s.People[i], changed = p, true
		}
	}
	if changed {
		s.save()
	}
}

// forget takes a computer off the list. It still belongs with this one, so it
// comes back when it is connected again.
func (s *store) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := len(s.People)
	s.People = slices.DeleteFunc(s.People, func(p person) bool { return p.ID == id })
	if len(s.People) != old {
		s.save()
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
