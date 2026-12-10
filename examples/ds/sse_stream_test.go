package main

import (
	"bufio"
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
