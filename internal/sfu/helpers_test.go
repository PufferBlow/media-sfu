package sfu

import (
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"
)

// newBareServer builds a Server with just the state the room, slot, HTTP and event paths touch: no config
// file, no bootstrap call, no listener. Tests that need a control plane point internalAPIBase at an
// httptest server themselves.
func newBareServer(t testing.TB) *Server {
	t.Helper()
	return &Server{
		rooms:        map[string]*room{},
		roomEnd:      map[string]*time.Timer{},
		eventQueue:   make(chan internalEvent, 8),
		httpClient:   http.DefaultClient,
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		eventWorkers: 1,
	}
}
