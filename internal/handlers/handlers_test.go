package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"forgotten-password-analyzer/internal/config"
	"forgotten-password-analyzer/internal/store"
)

func testHandler(t *testing.T) *Handler {
	t.Helper()
	s, err := store.New(filepath.Join(t.TempDir(), "resets.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{Store: s, Cfg: config.Config{BurstThreshold: 5, BurstWindowMin: 10, TotalThreshold: 20}}
}

func postReset(t *testing.T, h *Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/log-reset", strings.NewReader(body))
	req.RemoteAddr = "10.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.LogReset(rec, req)
	return rec
}

func TestLogResetAndList(t *testing.T) {
	h := testHandler(t)
	rec := postReset(t, h, `{"username":"amina","ip":"1.1.1.1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var a store.Attempt
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if a.ID != 1 || a.Username != "amina" || a.CreatedAt.IsZero() {
		t.Fatalf("bad attempt: %+v", a)
	}

	req := httptest.NewRequest(http.MethodGet, "/attempts", nil)
	rec = httptest.NewRecorder()
	h.Attempts(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var list []store.Attempt
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 attempt, got %d", len(list))
	}
}

func TestLogResetValidation(t *testing.T) {
	h := testHandler(t)
	for _, body := range []string{
		`{"username":""}`,
		`{}`,
		`{"username":"amina","ip":"not-an-ip"}`,
		`not json`,
	} {
		if rec := postReset(t, h, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: expected 400, got %d", body, rec.Code)
		}
	}
	if got := len(h.Store.All()); got != 0 {
		t.Fatalf("invalid requests should not be saved, got %d", got)
	}
}

func TestLogResetWrongMethod(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/log-reset", nil)
	rec := httptest.NewRecorder()
	h.LogReset(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestAlertsDetectBurst(t *testing.T) {
	h := &Handler{Store: mustStore(t), Cfg: config.Config{BurstThreshold: 2, BurstWindowMin: 10, TotalThreshold: 20}}
	for i := 0; i < 3; i++ {
		if rec := postReset(t, h, `{"username":"amina","ip":"1.1.1.1"}`); rec.Code != http.StatusCreated {
			t.Fatalf("log %d: expected 201, got %d", i, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/alerts", nil)
	rec := httptest.NewRecorder()
	h.Alerts(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var out struct {
		Total  int `json:"total"`
		Alerts []struct {
			Kind string `json:"kind"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Total != 3 || len(out.Alerts) == 0 {
		t.Fatalf("expected 3 total and at least one alert, got %+v", out)
	}
}

func TestAlertsQuietWhenCalm(t *testing.T) {
	h := testHandler(t)
	if rec := postReset(t, h, `{"username":"amina"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/alerts", nil)
	rec := httptest.NewRecorder()
	h.Alerts(rec, req)
	var out struct {
		Alerts []any `json:"alerts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Alerts) != 0 {
		t.Fatalf("expected no alerts for one reset, got %+v", out)
	}
}

func TestReportAndFilter(t *testing.T) {
	h := testHandler(t)
	_ = postReset(t, h, `{"username":"amina","ip":"1.1.1.1"}`)
	_ = postReset(t, h, `{"username":"bekele","ip":"2.2.2.2"}`)

	req := httptest.NewRequest(http.MethodGet, "/report", nil)
	rec := httptest.NewRecorder()
	h.Report(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report: expected 200, got %d", rec.Code)
	}
	var report struct {
		Total    int            `json:"total"`
		TopUsers map[string]int `json:"top_users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.TopUsers["amina"] != 1 {
		t.Fatalf("bad report: %+v", report)
	}

	req = httptest.NewRequest(http.MethodGet, "/attempts?user=amina", nil)
	rec = httptest.NewRecorder()
	h.Attempts(rec, req)
	var list []store.Attempt
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Username != "amina" {
		t.Fatalf("filter by user failed: %+v", list)
	}

	req = httptest.NewRequest(http.MethodGet, "/attempts?limit=abc", nil)
	rec = httptest.NewRecorder()
	h.Attempts(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad limit: expected 400, got %d", rec.Code)
	}
}

func TestHealth(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.Health(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func mustStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.New(filepath.Join(t.TempDir(), "resets.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
