package sfu

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/pion/webrtc/v4"
)

// connectedPeer is a peer with a real socket and PeerConnection, so removing it closes something.
func connectedPeer(t *testing.T, userID string) *peer {
	t.Helper()
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := webrtc.NewAPI().NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); pc.Close() })
	return &peer{UserID: userID, SessionID: "s1", WS: conn, PC: pc}
}

// roomWithTwo is a server holding u1 and u2 in one room, asking a fake Pufferblow.
func roomWithTwo(t *testing.T, answer http.HandlerFunc) (*Server, *room) {
	t.Helper()
	api := httptest.NewServer(answer)
	t.Cleanup(api.Close)
	s := newBareServer(t)
	s.internalAPIBase, s.internalSecret, s.httpClient = api.URL, "secret", api.Client()
	r := &room{SessionID: "s1", Peers: map[string]*peer{}, Tracks: map[string]*roomTrack{}}
	r.Peers["u1"], r.Peers["u2"] = connectedPeer(t, "u1"), connectedPeer(t, "u2")
	s.rooms["s1"] = r
	s.totalPeers.Store(2)
	return s, r
}

func TestAccessCheckDropsOnlyThoseTheServerNames(t *testing.T) {
	s, r := roomWithTwo(t, func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if req.URL.Path != "/participants/check" ||
			req.Header.Get("X-Pufferblow-Signature") != signPayload("secret", body) ||
			!strings.Contains(string(body), `{"session_id":"s1","user_id":"u1"}`) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"remove":[{"session_id":"s1","user_id":"u1","reason":"banned"},`+
			`{"session_id":"gone","user_id":"u2","reason":"banned"}]}`)
	})

	if !s.checkAccess() {
		t.Fatal("the endpoint exists")
	}

	if _, still := r.Peers["u1"]; still || r.Peers["u2"] == nil || s.totalPeers.Load() != 1 {
		t.Fatalf("expected only u1 dropped, left: %v (%d)", r.Peers, s.totalPeers.Load())
	}
}

func TestAccessCheckKeepsEveryoneWhenItCannotBeAnswered(t *testing.T) {
	for name, status := range map[string]int{"error": http.StatusInternalServerError, "older server": http.StatusNotFound} {
		s, r := roomWithTwo(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })

		supported := s.checkAccess()

		if len(r.Peers) != 2 || supported != (status != http.StatusNotFound) {
			t.Fatalf("%s: peers=%d supported=%v", name, len(r.Peers), supported)
		}
	}
}

func TestAccessCheckLoopStopsWithTheServer(t *testing.T) {
	s := newBareServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.startAccessCheckLoop(ctx)
	cancel()
}
