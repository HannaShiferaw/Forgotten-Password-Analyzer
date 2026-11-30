package store

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// Attempt is one forgotten-password reset request, as it was logged.
type Attempt struct {
	ID        int       `json:"id"`
	Username  string    `json:"username"`
	IP        string    `json:"ip"`
	CreatedAt time.Time `json:"created_at"`
}

// Store keeps every attempt in a JSON file, so nothing is lost when
// the server restarts. A lock guards it, so two requests at once
// cannot corrupt the file.
type Store struct {
	mu       sync.Mutex
	path     string
	attempts []Attempt
	nextID   int
}

func New(path string) (*Store, error) {
	s := &Store{path: path, nextID: 1}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // first run, nothing saved yet
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, &s.attempts); err != nil {
		return err
	}
	for _, a := range s.attempts {
		if a.ID >= s.nextID {
			s.nextID = a.ID + 1
		}
	}
	return nil
}

func (s *Store) save() error {
	data, err := json.MarshalIndent(s.attempts, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Add records one attempt and returns it with its id and time.
func (s *Store) Add(username, ip string) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := Attempt{ID: s.nextID, Username: username, IP: ip, CreatedAt: time.Now().UTC()}
	s.nextID++
	s.attempts = append(s.attempts, a)
	if err := s.save(); err != nil {
		return Attempt{}, err
	}
	return a, nil
}

// All returns a copy of every attempt, oldest first.
func (s *Store) All() []Attempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Attempt, len(s.attempts))
	copy(out, s.attempts)
	return out
}

// ByUser returns the attempts for one username.
func (s *Store) ByUser(username string) []Attempt {
	all := s.All()
	var out []Attempt
	for _, a := range all {
		if a.Username == username {
			out = append(out, a)
		}
	}
	return out
}
