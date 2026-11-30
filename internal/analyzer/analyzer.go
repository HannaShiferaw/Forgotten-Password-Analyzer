package analyzer

import (
	"time"

	"forgotten-password-analyzer/internal/config"
	"forgotten-password-analyzer/internal/store"
)

// Alert is one suspicious pattern the analyser found.
type Alert struct {
	Kind    string `json:"kind"`    // "user_burst", "ip_burst" or "total_spike"
	Subject string `json:"subject"` // the username, IP, or "all"
	Count   int    `json:"count"`
	Window  string `json:"window"`
	Message string `json:"message"`
}

// Report is the small dashboard: totals, the busiest users and IPs,
// any alerts, and the most recent attempts.
type Report struct {
	Total       int             `json:"total"`
	Last24Hours int             `json:"last_24_hours"`
	TopUsers    map[string]int  `json:"top_users"`
	TopIPs      map[string]int  `json:"top_ips"`
	Alerts      []Alert         `json:"alerts"`
	Recent      []store.Attempt `json:"recent"`
}

// Analyze looks at all the attempts and finds the suspicious ones:
// many resets for the same user, many from the same IP, or a spike
// in total resets, all inside their window.
func Analyze(attempts []store.Attempt, cfg config.Config) []Alert {
	now := time.Now().UTC()
	window := time.Duration(cfg.BurstWindowMin) * time.Minute
	var alerts []Alert

	countSince := func(when time.Time, match func(store.Attempt) bool) int {
		n := 0
		for _, a := range attempts {
			if a.CreatedAt.After(when) && match(a) {
				n++
			}
		}
		return n
	}

	seen := map[string]bool{}
	for _, a := range attempts {
		if a.CreatedAt.Before(now.Add(-window)) {
			continue
		}
		if !seen["user:"+a.Username] {
			seen["user:"+a.Username] = true
			if n := countSince(now.Add(-window), func(x store.Attempt) bool { return x.Username == a.Username }); n > cfg.BurstThreshold {
				alerts = append(alerts, Alert{
					Kind: "user_burst", Subject: a.Username, Count: n,
					Window:  window.String(),
					Message: "many password resets for one user in a short time",
				})
			}
		}
		if a.IP != "" && !seen["ip:"+a.IP] {
			seen["ip:"+a.IP] = true
			if n := countSince(now.Add(-window), func(x store.Attempt) bool { return x.IP == a.IP }); n > cfg.BurstThreshold {
				alerts = append(alerts, Alert{
					Kind: "ip_burst", Subject: a.IP, Count: n,
					Window:  window.String(),
					Message: "many password resets from one IP address in a short time",
				})
			}
		}
	}

	if n := countSince(now.Add(-time.Hour), func(store.Attempt) bool { return true }); n > cfg.TotalThreshold {
		alerts = append(alerts, Alert{
			Kind: "total_spike", Subject: "all", Count: n, Window: "1h",
			Message: "unusually many password resets in the last hour",
		})
	}
	return alerts
}

// Summarize builds the dashboard report for the given attempts.
func Summarize(attempts []store.Attempt, cfg config.Config) Report {
	now := time.Now().UTC()
	r := Report{
		Total:    len(attempts),
		TopUsers: map[string]int{},
		TopIPs:   map[string]int{},
		Alerts:   Analyze(attempts, cfg),
	}
	if r.Alerts == nil {
		r.Alerts = []Alert{}
	}
	for _, a := range attempts {
		if a.CreatedAt.After(now.Add(-24 * time.Hour)) {
			r.Last24Hours++
		}
		r.TopUsers[a.Username]++
		if a.IP != "" {
			r.TopIPs[a.IP]++
		}
	}
	const recentN = 10
	if len(attempts) > recentN {
		r.Recent = attempts[len(attempts)-recentN:]
	} else {
		r.Recent = attempts
	}
	if r.Recent == nil {
		r.Recent = []store.Attempt{}
	}
	return r
}
