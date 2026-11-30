package store

import (
	"path/filepath"
	"testing"
)

func TestAddAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resets.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Add("amina", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != 1 || a.Username != "amina" || a.CreatedAt.IsZero() {
		t.Fatalf("bad attempt returned: %+v", a)
	}
	if _, err := s.Add("bekele", "2.2.2.2"); err != nil {
		t.Fatal(err)
	}

	again, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	all := again.All()
	if len(all) != 2 {
		t.Fatalf("expected 2 attempts after reload, got %d", len(all))
	}
	if all[0].Username != "amina" || all[1].Username != "bekele" {
		t.Fatalf("wrong order after reload: %+v", all)
	}

	third, err := again.Add("chaltu", "3.3.3.3")
	if err != nil {
		t.Fatal(err)
	}
	if third.ID != 3 {
		t.Fatalf("expected next id 3 after reload, got %d", third.ID)
	}
}

func TestByUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resets.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.Add("amina", "1.1.1.1")
	_, _ = s.Add("bekele", "2.2.2.2")
	_, _ = s.Add("amina", "1.1.1.1")
	if got := s.ByUser("amina"); len(got) != 2 {
		t.Fatalf("expected 2 attempts for amina, got %d", len(got))
	}
	if got := s.ByUser("nobody"); len(got) != 0 {
		t.Fatalf("expected 0 attempts for nobody, got %d", len(got))
	}
}

func TestEmptyStore(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "resets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.All(); len(got) != 0 {
		t.Fatalf("new store should be empty, got %d", len(got))
	}
}
