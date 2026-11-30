package analyzer

import (
	"testing"
	"time"

	"forgotten-password-analyzer/internal/config"
	"forgotten-password-analyzer/internal/store"
)

func testCfg() config.Config {
	return config.Config{BurstThreshold: 2, BurstWindowMin: 10, TotalThreshold: 5}
}

func attempt(id int, user, ip string, at time.Time) store.Attempt {
	return store.Attempt{ID: id, Username: user, IP: ip, CreatedAt: at}
}

func TestUserBurstDetected(t *testing.T) {
	now := time.Now().UTC()
	attempts := []store.Attempt{
		attempt(1, "amina", "1.1.1.1", now.Add(-2*time.Minute)),
		attempt(2, "amina", "1.1.1.1", now.Add(-1*time.Minute)),
		attempt(3, "amina", "1.1.1.1", now),
	}
	alerts := Analyze(attempts, testCfg())
	found := false
	for _, a := range alerts {
		if a.Kind == "user_burst" && a.Subject == "amina" && a.Count == 3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a user_burst alert for amina, got %+v", alerts)
	}
}

func TestIPBurstDetected(t *testing.T) {
	now := time.Now().UTC()
	attempts := []store.Attempt{
		attempt(1, "a", "9.9.9.9", now.Add(-2*time.Minute)),
		attempt(2, "b", "9.9.9.9", now.Add(-1*time.Minute)),
		attempt(3, "c", "9.9.9.9", now),
	}
	alerts := Analyze(attempts, testCfg())
	found := false
	for _, a := range alerts {
		if a.Kind == "ip_burst" && a.Subject == "9.9.9.9" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an ip_burst alert, got %+v", alerts)
	}
}

func TestOldAttemptsDoNotAlert(t *testing.T) {
	old := time.Now().UTC().Add(-2 * time.Hour)
	attempts := []store.Attempt{
		attempt(1, "amina", "1.1.1.1", old),
		attempt(2, "amina", "1.1.1.1", old.Add(time.Minute)),
		attempt(3, "amina", "1.1.1.1", old.Add(2*time.Minute)),
	}
	if alerts := Analyze(attempts, testCfg()); len(alerts) != 0 {
		t.Fatalf("old attempts should not alert, got %+v", alerts)
	}
}

func TestBelowThresholdNoAlert(t *testing.T) {
	now := time.Now().UTC()
	attempts := []store.Attempt{
		attempt(1, "amina", "1.1.1.1", now.Add(-time.Minute)),
		attempt(2, "amina", "1.1.1.1", now),
	}
	if alerts := Analyze(attempts, testCfg()); len(alerts) != 0 {
		t.Fatalf("two resets should not alert with threshold 2, got %+v", alerts)
	}
}

func TestTotalSpike(t *testing.T) {
	now := time.Now().UTC()
	var attempts []store.Attempt
	for i := 0; i < 6; i++ {
		attempts = append(attempts, attempt(i+1, "user"+string(rune('a'+i)), "1.1.1."+string(rune('1'+i)), now.Add(-time.Duration(i)*time.Minute)))
	}
	alerts := Analyze(attempts, testCfg())
	found := false
	for _, a := range alerts {
		if a.Kind == "total_spike" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a total_spike alert, got %+v", alerts)
	}
}

func TestSummarize(t *testing.T) {
	now := time.Now().UTC()
	attempts := []store.Attempt{
		attempt(1, "amina", "1.1.1.1", now.Add(-time.Hour)),
		attempt(2, "amina", "1.1.1.1", now),
		attempt(3, "bekele", "2.2.2.2", now),
	}
	r := Summarize(attempts, testCfg())
	if r.Total != 3 || r.Last24Hours != 3 {
		t.Fatalf("expected total 3 and last 24h 3, got %+v", r)
	}
	if r.TopUsers["amina"] != 2 || r.TopUsers["bekele"] != 1 {
		t.Fatalf("wrong top users: %+v", r.TopUsers)
	}
	if len(r.Recent) != 3 {
		t.Fatalf("expected 3 recent attempts, got %d", len(r.Recent))
	}
}
