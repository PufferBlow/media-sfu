package sfu

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func getJSON(t *testing.T, h http.Handler, path string, header map[string]string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s did not return JSON: %v (%q)", path, err, rec.Body.String())
		}
	}
	return rec.Code, body
}

func TestHealthAndReadinessReportPeersAndRooms(t *testing.T) {
	s := newBareServer(t)
	s.totalPeers.Store(3)
	s.getOrCreateRoom("sess-1", "chan-1")

	for _, path := range []string{"/healthz", "/readyz"} {
		code, body := getJSON(t, s.routes(), path, nil)
		if code != http.StatusOK || body["status"] != "ok" {
			t.Fatalf("%s: got %d %v", path, code, body)
		}
		if body["total_peers"] != float64(3) || body["active_rooms"] != float64(1) {
			t.Fatalf("%s: wrong counts %v", path, body)
		}
	}
}

func TestMetricsIsOpenWithoutASecret(t *testing.T) {
	s := newBareServer(t)
	s.maxTotalPeers = 50
	s.roomEndGrace = 15 * time.Second
	s.totalJoins.Add(4)
	s.droppedInternalEvents.Add(2)
	r, _ := s.getOrCreateRoom("sess-1", "chan-1")
	r.Peers["p1"] = &peer{}

	code, body := getJSON(t, s.routes(), "/metrics", nil)
	if code != http.StatusOK {
		t.Fatalf("metrics: %d", code)
	}
	if body["max_total_peers"] != float64(50) || body["room_end_grace_seconds"] != float64(15) ||
		body["total_joins"] != float64(4) || body["dropped_internal_events"] != float64(2) {
		t.Fatalf("metrics: wrong values %v", body)
	}
	rooms, _ := body["rooms"].([]any)
	if len(rooms) != 1 || rooms[0].(map[string]any)["peers"] != float64(1) {
		t.Fatalf("metrics: expected one room with one peer, got %v", body["rooms"])
	}
}

func TestMetricsRequiresTheSignatureWhenASecretIsConfigured(t *testing.T) {
	s := newBareServer(t)
	s.metricsSecret = "metrics-secret"

	mac := hmac.New(sha256.New, []byte("metrics-secret"))
	mac.Write([]byte("/metrics"))
	good := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if code, _ := getJSON(t, s.routes(), "/metrics", nil); code != http.StatusUnauthorized {
		t.Fatalf("no signature: expected 401, got %d", code)
	}
	if code, _ := getJSON(t, s.routes(), "/metrics", map[string]string{"X-Pufferblow-Signature": "sha256=deadbeef"}); code != http.StatusUnauthorized {
		t.Fatalf("wrong signature: expected 401, got %d", code)
	}
	if code, _ := getJSON(t, s.routes(), "/metrics", map[string]string{"X-Pufferblow-Signature": good}); code != http.StatusOK {
		t.Fatalf("right signature: expected 200, got %d", code)
	}
}
