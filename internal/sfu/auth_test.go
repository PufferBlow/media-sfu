package sfu

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// controlPlane answers /consume-join-token with whatever status and body the test sets.
func controlPlane(t *testing.T, status int, body string) (*Server, *string) {
	t.Helper()
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "tok") {
			t.Errorf("join token was not forwarded: %s", raw)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	s := newBareServer(t)
	s.internalAPIBase = srv.URL
	s.internalSecret = "secret"
	s.httpClient = srv.Client()
	return s, &gotPath
}

func claimsBody(t *testing.T, c joinClaims) string {
	t.Helper()
	b, err := json.Marshal(consumeTokenResponse{StatusCode: 200, Claims: c})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestConsumeJoinTokenReturnsTheClaimsTheAPIIssued(t *testing.T) {
	s, path := controlPlane(t, 200, claimsBody(t, joinClaims{Sub: "u1", SessionID: "s1", ChannelID: "c1", Scope: "recv send_audio"}))
	claims, err := s.consumeJoinToken("tok")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if *path != "/consume-join-token" || claims.Sub != "u1" || claims.SessionID != "s1" || !claims.hasScope("send_audio") {
		t.Fatalf("wrong result: path=%q claims=%+v", *path, claims)
	}
}

func TestConsumeJoinTokenRejectsABlankToken(t *testing.T) {
	s := newBareServer(t)
	if _, err := s.consumeJoinToken("   "); err == nil {
		t.Fatal("a blank token must be refused before any request is made")
	}
}

func TestConsumeJoinTokenRefusesWhatTheAPIRefuses(t *testing.T) {
	s, _ := controlPlane(t, 401, `{"detail":"token already used"}`)
	_, err := s.consumeJoinToken("tok")
	if err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("expected the API's reason in the error, got %v", err)
	}

	s, _ = controlPlane(t, 500, "")
	if _, err := s.consumeJoinToken("tok"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected the status in the error, got %v", err)
	}
}

func TestConsumeJoinTokenRejectsIncompleteOrScopelessClaims(t *testing.T) {
	cases := map[string]joinClaims{
		"no subject":    {SessionID: "s", ChannelID: "c", Scope: "recv"},
		"no session":    {Sub: "u", ChannelID: "c", Scope: "recv"},
		"no channel":    {Sub: "u", SessionID: "s", Scope: "recv"},
		"no scope":      {Sub: "u", SessionID: "s", ChannelID: "c"},
		"unknown scope": {Sub: "u", SessionID: "s", ChannelID: "c", Scope: "admin"},
	}
	for name, c := range cases {
		s, _ := controlPlane(t, 200, claimsBody(t, c))
		if _, err := s.consumeJoinToken("tok"); err == nil {
			t.Errorf("%s: expected the token to be rejected", name)
		}
	}
}

func TestConsumeJoinTokenRejectsGarbageFromTheAPI(t *testing.T) {
	s, _ := controlPlane(t, 200, "not json")
	if _, err := s.consumeJoinToken("tok"); err == nil {
		t.Fatal("expected a decode error")
	}
}

func TestConsumeJoinTokenSurfacesATransportFailure(t *testing.T) {
	s := newBareServer(t)
	s.internalAPIBase = "http://127.0.0.1:1" // nothing listens here
	if _, err := s.consumeJoinToken("tok"); err == nil {
		t.Fatal("expected a connection error")
	}
}
