package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// writeEvent writes one SSE event with sender name.
func writeEvent(w http.ResponseWriter, name string) {
	payload, _ := json.Marshal(sseEvent{Sender: name})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
	w.(http.Flusher).Flush()
}

// TestEventStreamOutlivesTheRequestTimeoutAndReconnects checks that the event stream outlives the timeout of
// the other DS requests, and that the client connects again when the stream ends.
func TestEventStreamOutlivesTheRequestTimeoutAndReconnects(t *testing.T) {
	oldTimeout, oldDelay := requestTimeout, reconnectDelay
	requestTimeout, reconnectDelay = 300*time.Millisecond, 10*time.Millisecond
	defer func() { requestTimeout, reconnectDelay = oldTimeout, oldDelay }()

	var conns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch conns.Add(1) {
		case 1:
			// One connection that lasts longer than requestTimeout.
			writeEvent(w, "early")
			select {
			case <-time.After(3 * requestTimeout):
			case <-r.Context().Done():
				return
			}
			writeEvent(w, "late")
		default:
			writeEvent(w, "after-reconnect")
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	s := &runtimeState{user: "me", ds: newDSClient(srv.URL), groupIDText: "g"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 8)
	go s.consumeEventsWith(ctx, func(e sseEvent) { got <- e.Sender })

	for _, want := range []string{"early", "late", "after-reconnect"} {
		select {
		case name := <-got:
			if name != want {
				t.Fatalf("event %q, want %q", name, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("event %q not received (connections: %d)", want, conns.Load())
		}
	}
}

// TestEventStreamReconnectDelayGrowsAndResets checks that the client waits longer after each failed attempt
// to open the event stream, and starts again from the first delay after the DS accepted a stream.
func TestEventStreamReconnectDelayGrowsAndResets(t *testing.T) {
	oldDelay, oldMax := reconnectDelay, maxReconnectDelay
	reconnectDelay, maxReconnectDelay = 30*time.Millisecond, 10*time.Second
	defer func() { reconnectDelay, maxReconnectDelay = oldDelay, oldMax }()

	var mu sync.Mutex
	var times []time.Time
	connected := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		n := len(times)
		mu.Unlock()
		switch {
		case n <= 3:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case n == 4:
			// The DS accepts the stream and ends it at once.
			w.WriteHeader(http.StatusOK)
		default:
			close(connected)
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	s := &runtimeState{user: "me", ds: newDSClient(srv.URL), groupIDText: "g"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.consumeEvents(ctx)
	select {
	case <-connected:
	case <-time.After(10 * time.Second):
		t.Fatal("the client did not connect again")
	}

	mu.Lock()
	defer mu.Unlock()
	gap := func(i int) time.Duration { return times[i+1].Sub(times[i]) }
	// Three failures wait 30, 60 and 120 ms; timers never fire early, so these are lower bounds.
	for i, min := range []time.Duration{30 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond} {
		if got := gap(i); got < min {
			t.Errorf("wait after failed attempt %d = %v, want at least %v", i+1, got, min)
		}
	}
	// After the accepted stream the wait is the first delay again (30 ms), not the next one (240 ms).
	if got := gap(3); got > 150*time.Millisecond {
		t.Errorf("wait after an accepted stream = %v, want the first delay", got)
	}
}

// TestHandleEventSkipsTheMembersOwnMessages checks that handleEvent processes the messages of other members
// and skips the ones that the member sent itself.
func TestHandleEventSkipsTheMembersOwnMessages(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)

	s := &runtimeState{user: "me"}
	s.handleEvent(sseEvent{Sender: "me", Message: []byte("not an MLS message")})
	if out.Len() != 0 {
		t.Errorf("the member's own message was processed: %q", out.String())
	}
	s.handleEvent(sseEvent{Sender: "other", Message: []byte("not an MLS message")})
	if !strings.Contains(out.String(), "processing incoming message failed") {
		t.Errorf("another member's message was not processed, log: %q", out.String())
	}
}

// TestStreamEventsRefusesAnInvalidGroupID checks that streamEvents returns an error, without connecting,
// when the request for the stream cannot be built.
func TestStreamEventsRefusesAnInvalidGroupID(t *testing.T) {
	s := &runtimeState{user: "me", ds: newDSClient("http://127.0.0.1:1"), groupIDText: "bad\nid"}
	connected, err := s.streamEvents(context.Background(), func(sseEvent) {})
	if connected || err == nil {
		t.Errorf("streamEvents = (%v, %v), want (false, an error)", connected, err)
	}
}

// TestEventStreamStopsWhenTheContextEndsDuringTheWait checks that the client stops waiting to reconnect, and
// returns, when its context ends.
func TestEventStreamStopsWhenTheContextEndsDuringTheWait(t *testing.T) {
	oldDelay := reconnectDelay
	reconnectDelay = time.Minute
	defer func() { reconnectDelay = oldDelay }()

	attempted := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		select {
		case attempted <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	s := &runtimeState{user: "me", ds: newDSClient(srv.URL), groupIDText: "g"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.consumeEvents(ctx)
		close(done)
	}()
	<-attempted
	// Let the client finish the attempt and start waiting to reconnect.
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("consumeEvents did not return after its context ended")
	}
}
