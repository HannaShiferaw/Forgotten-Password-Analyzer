package handlers

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"forgotten-password-analyzer/internal/analyzer"
	"forgotten-password-analyzer/internal/config"
	"forgotten-password-analyzer/internal/store"
)

// Handler carries the store and the settings every endpoint needs.
type Handler struct {
	Store *store.Store
	Cfg   config.Config
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method != want {
		writeError(w, http.StatusMethodNotAllowed, "only "+want+" is allowed here")
		return false
	}
	return true
}

// Health says the server is up.
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type logResetRequest struct {
	Username string `json:"username"`
	IP       string `json:"ip"`
}

// LogReset records one forgotten-password attempt. The username is
// required; the IP is taken from the request when it is not given.
func (h *Handler) LogReset(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	var req logResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be valid JSON")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if len(req.Username) > 100 {
		writeError(w, http.StatusBadRequest, "username is too long")
		return
	}
	ip := strings.TrimSpace(req.IP)
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	if ip != "" && net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "ip must be a valid IP address")
		return
	}
	a, err := h.Store.Add(req.Username, ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not save the reset")
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

// Alerts lists every suspicious pattern found right now.
func (h *Handler) Alerts(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	alerts := analyzer.Analyze(h.Store.All(), h.Cfg)
	if alerts == nil {
		alerts = []analyzer.Alert{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":  len(h.Store.All()),
		"alerts": alerts,
	})
}

// Report is the small dashboard: totals, busiest users and IPs,
// alerts, and the ten most recent attempts.
func (h *Handler) Report(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, analyzer.Summarize(h.Store.All(), h.Cfg))
}

// Attempts lists the logged resets, newest last. Use ?user= to see
// only one person, and ?limit= to ask for fewer.
func (h *Handler) Attempts(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	var list []store.Attempt
	if user := strings.TrimSpace(r.URL.Query().Get("user")); user != "" {
		list = h.Store.ByUser(user)
	} else {
		list = h.Store.All()
	}
	if list == nil {
		list = []store.Attempt{}
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a number")
			return
		}
		if n < len(list) {
			list = list[len(list)-n:]
		}
	}
	writeJSON(w, http.StatusOK, list)
}
