package main

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSSEStreamOutlivesTheWriteTimeout checks that the server's WriteTimeout does not end an event stream,
// and that an idle stream gets heartbeats.
func TestSSEStreamOutlivesTheWriteTimeout(t *testing.T) {
	oldHeartbeat := sseHeartbeat
	sseHeartbeat = 200 * time.Millisecond
	defer func() { sseHeartbeat = oldHeartbeat }()

	ds := newDeliveryService()
	ds.groups["g"] = &groupState{keyPackages: map[string][]byte{}}
	ds.sseClients["g"] = map[chan sseEvent]struct{}{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /groups/{id}/events", ds.handleSSE)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.WriteTimeout = time.Second
	srv.Start()
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/groups/g/events") //nolint:noctx // the stream ends with the server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	time.Sleep(200 * time.Millisecond)
	ds.broadcast("g", sseEvent{Sender: "a", Message: []byte("early")})
	time.Sleep(1300 * time.Millisecond) // past the WriteTimeout
	ds.broadcast("g", sseEvent{Sender: "a", Message: []byte("late")})

	events, pings := 0, 0
	deadline := time.After(2 * time.Second)
	for events < 2 {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("stream ended after %d events", events)
			}
			switch {
			case strings.HasPrefix(line, "data: "):
				events++
			case strings.HasPrefix(line, ": ping"):
				pings++
			}
		case <-deadline:
			t.Fatalf("received %d of 2 events", events)
		}
	}
	if pings == 0 {
		t.Errorf("no heartbeat on an idle stream")
	}
}

// TestSSEWithoutFlushIsRefused checks that a stream is refused with an error when the ResponseWriter
// cannot flush, and that the client is not left registered.
func TestSSEWithoutFlushIsRefused(t *testing.T) {
	ds := newDeliveryService()
	ds.groups["g"] = &groupState{keyPackages: map[string][]byte{}}
	ds.sseClients["g"] = map[chan sseEvent]struct{}{}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/groups/g/events", http.NoBody)
	req.SetPathValue("id", "g")
	rec := httptest.NewRecorder()
	// The anonymous struct hides the recorder's Flush, as a writer that cannot flush would.
	ds.handleSSE(struct{ http.ResponseWriter }{rec}, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if ct := rec.Header().Get("Content-Type"); strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q on a refused stream", ct)
	}
	if n := len(ds.sseClients["g"]); n != 0 {
		t.Fatalf("%d clients left registered", n)
	}
}

// TestCreateGroupWhileBroadcasting checks that creating groups and broadcasting to them at the same time
// is safe: both use sseClients. The race detector reports it otherwise.
func TestCreateGroupWhileBroadcasting(t *testing.T) {
	ds := newDeliveryService()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 50 {
			ds.broadcast(fmt.Sprintf("g%d", i), sseEvent{Sender: "a"})
		}
	}()
	for i := range 50 {
		body := strings.NewReader(fmt.Sprintf(`{"group_id":"g%d"}`, i))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/groups", body)
		rec := httptest.NewRecorder()
		ds.handleCreateGroup(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("creating group g%d: status %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	<-done
}
