package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthReportsAutoReconnect(t *testing.T) {
	s := New(Config{AutoReconnect: func() string { return "paused" }})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+HealthPath, nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var h Health
	if err := json.NewDecoder(rec.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	if h.AutoReconnect != "paused" {
		t.Errorf("AutoReconnect = %q", h.AutoReconnect)
	}
}
