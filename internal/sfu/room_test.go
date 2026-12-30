package sfu

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReservePeerSlotStopsAtTheGlobalCap(t *testing.T) {
	s := newBareServer(t)
	s.maxTotalPeers = 2

	if !s.reservePeerSlot() || !s.reservePeerSlot() {
		t.Fatal("the first two slots should be granted")
	}
	if s.reservePeerSlot() {
		t.Fatal("a third slot must be refused at the cap")
	}
	s.releasePeerSlot()
	if !s.reservePeerSlot() {
		t.Fatal("a released slot should be reusable")
	}
	if got := s.totalPeers.Load(); got != 2 {
		t.Fatalf("expected 2 peers, got %d", got)
	}
}

func TestReservePeerSlotWithoutACapIsUnlimited(t *testing.T) {
	s := newBareServer(t)
	for i := 0; i < 1000; i++ {
		if !s.reservePeerSlot() {
			t.Fatalf("slot %d refused although no cap is set", i)
		}
	}
}

func TestReservePeerSlotNeverOversubscribesUnderContention(t *testing.T) {
	s := newBareServer(t)
	s.maxTotalPeers = 50

	var granted int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.reservePeerSlot() {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if granted != 50 || s.totalPeers.Load() != 50 {
		t.Fatalf("expected exactly 50 grants, got %d (counter %d)", granted, s.totalPeers.Load())
	}
}

func TestGetOrCreateRoomIsIdempotentPerSession(t *testing.T) {
	s := newBareServer(t)
	a, created := s.getOrCreateRoom("s1", "c1")
	b, createdAgain := s.getOrCreateRoom("s1", "c1")
	other, _ := s.getOrCreateRoom("s2", "c2")

	if !created || createdAgain || a != b || a == other {
		t.Fatalf("unexpected room identity: created=%v again=%v same=%v", created, createdAgain, a == b)
	}
	if s.totalRooms.Load() != 2 {
		t.Fatalf("expected 2 rooms counted, got %d", s.totalRooms.Load())
	}
}

func TestDeleteRoomIfEmptyKeepsARoomThatHasPeers(t *testing.T) {
	s := newBareServer(t)
	r, _ := s.getOrCreateRoom("s1", "c1")
	r.Peers["p"] = &peer{}

	s.deleteRoomIfEmpty(r)
	if _, ok := s.rooms["s1"]; !ok {
		t.Fatal("a room with a peer must not be deleted")
	}
	delete(r.Peers, "p")
	s.deleteRoomIfEmpty(r)
	if _, ok := s.rooms["s1"]; ok {
		t.Fatal("an empty room should be deleted")
	}
}

func TestEmptyRoomEndsImmediatelyWhenThereIsNoGrace(t *testing.T) {
	s := newBareServer(t)
	s.roomEndGrace = 0
	r, _ := s.getOrCreateRoom("s1", "c1")

	s.scheduleRoomEndGrace(r)

	if _, ok := s.rooms["s1"]; ok {
		t.Fatal("the room should be gone")
	}
	select {
	case ev := <-s.eventQueue:
		if ev.EventType != "session_ended" || ev.Payload["reason"] != "empty" {
			t.Fatalf("wrong event %+v", ev)
		}
	default:
		t.Fatal("expected a session_ended event")
	}
}

func TestGraceTimerEndsTheSessionOnlyIfTheRoomStaysEmpty(t *testing.T) {
	s := newBareServer(t)
	s.roomEndGrace = 30 * time.Millisecond
	r, _ := s.getOrCreateRoom("s1", "c1")

	s.scheduleRoomEndGrace(r)
	if len(s.eventQueue) != 0 {
		t.Fatal("the session must not end before the grace period")
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-s.eventQueue:
			if ev.EventType != "session_ended" || ev.Payload["reason"] != "empty_grace_timeout" {
				t.Fatalf("wrong event %+v", ev)
			}
			return
		case <-deadline:
			t.Fatal("grace period never elapsed")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestRejoiningWithinTheGraceKeepsTheSession(t *testing.T) {
	s := newBareServer(t)
	s.roomEndGrace = 40 * time.Millisecond
	r, _ := s.getOrCreateRoom("s1", "c1")

	s.scheduleRoomEndGrace(r)
	r.Peers["p"] = &peer{} // someone reconnects
	s.scheduleRoomEndGrace(r)

	time.Sleep(120 * time.Millisecond)
	if len(s.eventQueue) != 0 {
		t.Fatal("session_ended fired although a peer came back")
	}
	if _, ok := s.rooms["s1"]; !ok {
		t.Fatal("the room should have survived")
	}
	if s.roomEnd["s1"] != nil {
		t.Fatal("the timer should have been cancelled")
	}
}

func TestEmitInternalEventDropsAndCountsWhenTheQueueIsFull(t *testing.T) {
	s := newBareServer(t)
	s.eventQueue = make(chan internalEvent, 1)

	s.emitInternalEvent("a", nil)
	s.emitInternalEvent("b", nil)
	s.emitInternalEvent("c", nil)

	if len(s.eventQueue) != 1 || s.droppedInternalEvents.Load() != 2 {
		t.Fatalf("expected 1 queued and 2 dropped, got %d and %d", len(s.eventQueue), s.droppedInternalEvents.Load())
	}
}

func TestEventWorkersDeliverQueuedEventsSignedToTheAPI(t *testing.T) {
	type got struct {
		path, sig, body string
	}
	seen := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen <- got{r.URL.Path, r.Header.Get("X-Pufferblow-Signature"), string(raw)}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	s := newBareServer(t)
	s.internalAPIBase = srv.URL
	s.internalSecret = "secret"
	s.httpClient = srv.Client()
	s.startEventWorkers()
	defer close(s.eventQueue)

	s.emitInternalEvent("participant_joined", map[string]any{"session_id": "s1"})

	select {
	case g := <-seen:
		if g.path != "/events" || g.sig != signPayload("secret", []byte(g.body)) {
			t.Fatalf("bad delivery: %+v", g)
		}
		if !strings.Contains(g.body, `"event_type":"participant_joined"`) || !strings.Contains(g.body, `"session_id":"s1"`) {
			t.Fatalf("event body incomplete: %s", g.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("event was never delivered")
	}
}

func TestPostInternalEventSurvivesRejectionsAndTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	s := newBareServer(t)
	s.internalAPIBase = srv.URL
	s.httpClient = srv.Client()
	s.postInternalEvent(internalEvent{EventType: "x"}) // backend rejects: logged, no panic

	s.internalAPIBase = "http://127.0.0.1:1"
	s.postInternalEvent(internalEvent{EventType: "x"}) // transport error: logged, no panic
}
