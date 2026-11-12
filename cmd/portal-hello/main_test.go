package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// Proves SPEC §13 (testing): the trial's page names both checks it shows,
// the fetch of /echo and the WebSocket round trip, so a browser trial can
// tell them apart.
func TestPage(t *testing.T) {
	srv := httptest.NewServer(handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	for _, want := range []string{"hello", `fetch("/echo")`, "/ws"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content type %q", ct)
	}
}

// Proves SPEC §13 (testing): /echo shows the method, the host and the two
// forwarding headers a trial looks for, and nothing else of the request.
func TestEchoSaysOnlyWhatTheTrialChecks(t *testing.T) {
	req := httptest.NewRequest("POST", "http://trial.example.test/echo", nil)
	req.Header.Set("X-Forwarded-For", "192.0.2.7")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Cookie", "secret=1")
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	handler().ServeHTTP(rec, req)
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"method": "POST", "host": "trial.example.test",
		"X-Forwarded-For": "192.0.2.7", "X-Forwarded-Proto": "https",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Error("echo repeated a header it should not")
	}
}

// Proves SPEC §13 (testing): /ws sends back each message, in order, so a
// trial can tell that a tunnel carries WebSockets both ways.
func TestWebSocketEchoes(t *testing.T) {
	srv := httptest.NewServer(handler())
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ws, err := websocket.Dial(url, "", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	for _, m := range []string{"one", "two"} {
		if err := websocket.Message.Send(ws, m); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := websocket.Message.Receive(ws, &got); err != nil || got != m {
			t.Fatalf("got %q, %v; want %q", got, err, m)
		}
	}
}

// Proves SPEC §13 (testing): /stream writes five lines and the first one
// arrives before the last is written, so a trial can tell a proxy that
// buffers a response from one that streams it.
func TestStreamFlushes(t *testing.T) {
	srv := httptest.NewServer(handler())
	defer srv.Close()
	start := time.Now()
	resp, err := http.Get(srv.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	first, err := r.ReadString('\n')
	if err != nil || first != "line 1\n" {
		t.Fatalf("first line %q, %v", first, err)
	}
	// The whole stream takes four gaps; the first line must come well before.
	if time.Since(start) > streamGap*3 {
		t.Error("the first line was held back")
	}
	n := 1
	for {
		if _, err := r.ReadString('\n'); err != nil {
			break
		}
		n++
	}
	if n != streamLines {
		t.Errorf("%d lines, want %d", n, streamLines)
	}
}

// Proves SPEC §13 (testing): the server has fixed timeouts and a 64 kB
// header limit, so a trial's service cannot be held open or fed without end.
func TestServerLimits(t *testing.T) {
	s := server()
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Error("a timeout is not set")
	}
	if s.MaxHeaderBytes != 64<<10 {
		t.Errorf("header limit %d", s.MaxHeaderBytes)
	}
}
