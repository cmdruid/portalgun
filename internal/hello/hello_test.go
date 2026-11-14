package hello

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
	return rec
}

func counts(t *testing.T, h http.Handler) map[string]int {
	t.Helper()
	var got map[string]int
	if err := json.Unmarshal(get(t, h, "/count").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// Proves SPEC §13 (testing): the trial's page names both checks it shows,
// the fetch of /echo and the WebSocket round trip, so a browser trial can
// tell them apart.
func TestPage(t *testing.T) {
	srv := httptest.NewServer(Handler())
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

// Proves SPEC §13 (testing): /echo shows the method, the host, the two
// forwarding headers a trial looks for, and every header of the request, so
// a trial can read the headers blue adds.
func TestEchoShowsEveryHeader(t *testing.T) {
	req := httptest.NewRequest("POST", "http://trial.example.test/echo", nil)
	req.Header.Set("X-Forwarded-For", "192.0.2.7")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Portalgun-Link", "0123")
	req.Header.Set("X-Portalgun-Payload", "")
	req.Header.Set("X-Portalgun-Session", "abcd")
	req.Header.Add("X-Twice", "a")
	req.Header.Add("X-Twice", "b")
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	var got echoReply
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.Host != "trial.example.test" || got.For != "192.0.2.7" || got.Proto != "https" {
		t.Errorf("got %+v", got)
	}
	for name, want := range map[string][]string{
		"X-Portalgun-Link": {"0123"}, "X-Portalgun-Payload": {""}, "X-Portalgun-Session": {"abcd"},
		"X-Forwarded-For": {"192.0.2.7"}, "X-Twice": {"a", "b"},
	} {
		if g := got.Headers[name]; strings.Join(g, "|") != strings.Join(want, "|") || len(g) != len(want) {
			t.Errorf("header %s = %q, want %q", name, g, want)
		}
	}
	// The smoke scripts grep these two spellings.
	for _, want := range []string{`"X-Forwarded-Proto":"https"`, `"host":"trial.example.test"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("body lacks %s", want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"), digest rules K-29: /echo shows the path, the raw request-target and the raw
// query exactly as the service received them, so a trial can tell what blue
// passed on.
func TestEchoShowsPathTargetAndQuery(t *testing.T) {
	req := httptest.NewRequest("GET", "/echo?a=1&b=%2Fx&a=2", nil)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	var got echoReply
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Path != "/echo" || got.Target != "/echo?a=1&b=%2Fx&a=2" || got.Query != "a=1&b=%2Fx&a=2" {
		t.Errorf("got path %q target %q query %q", got.Path, got.Target, got.Query)
	}
	for _, want := range []string{`"path":"/echo"`, `"target":`, `"query":`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("body lacks %s", want)
		}
	}
}

// Proves SPEC §13 (testing): /ws sends back each message, in order, so a
// trial can tell that a tunnel carries WebSockets both ways.
func TestWebSocketEchoes(t *testing.T) {
	srv := httptest.NewServer(Handler())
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
	srv := httptest.NewServer(Handler())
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

// Proves SPEC §13 (testing): /count says how many requests each path has
// received, in the handler's own state: a second handler starts from zero,
// and the WebSocket's upgrade is counted as /ws.
func TestCountCountsEachPathPerHandler(t *testing.T) {
	h, other := Handler(), Handler()
	get(t, h, "/echo")
	get(t, h, "/echo")
	get(t, h, "/")
	get(t, h, "/nowhere")
	got := counts(t, h)
	want := map[string]int{"/echo": 2, "/": 1, "/nowhere": 1, "/count": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("count of %s = %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("counts %v", got)
	}
	if o := counts(t, other); o["/echo"] != 0 || o["/count"] != 1 {
		t.Errorf("another handler's counts %v", o)
	}

	srv := httptest.NewServer(h)
	defer srv.Close()
	ws, err := websocket.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", "", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if n := counts(t, h)["/ws"]; n != 1 {
		t.Errorf("count of /ws = %d, want 1", n)
	}
}

// Proves SPEC §13 (testing): what /count keeps is bounded, as the paths
// come from the network.
func TestCountIsBounded(t *testing.T) {
	h := Handler()
	for i := 0; i < maxPaths+50; i++ {
		get(t, h, "/p"+strings.Repeat("x", i%7)+url.PathEscape(string(rune('a'+i%26)))+strings.Repeat("y", i/26))
	}
	get(t, h, "/"+strings.Repeat("z", 10000))
	got := counts(t, h)
	if len(got) > maxPaths+2 {
		t.Errorf("%d paths kept", len(got))
	}
	for k := range got {
		if len(k) > maxPathBytes {
			t.Errorf("a path of %d bytes kept", len(k))
		}
	}
}

// Proves SPEC §13 (testing): /attack's page tries, in order, a WebSocket, a
// fetch with credentials in no-cors mode and in cors mode, and a frame, all
// against the victim's name, and reports each into an element with a fixed id.
func TestAttackPageTriesTheVictim(t *testing.T) {
	rec := get(t, Handler(), "/attack?victim=demo.example.test")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("status %d, type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	order := []string{
		`id="result"`, `const victim = "demo.example.test";`,
		`new WebSocket("wss://" + victim + "/ws")`, `/echo"`, `credentials: "include"`, `createElement("iframe")`,
		// The chain that runs them, in order.
		"tryWS().then(", `tryFetch("no-cors", "fetchNoCors")`, `tryFetch("cors", "fetchCors")`, "tryFrame()",
		`report.done = true`,
	}
	at := 0
	for _, want := range order {
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("page lacks %q after offset %d", want, at)
		}
		at += i
	}
	for _, key := range []string{`ws:`, `fetchNoCors:`, `fetchCors:`, `frame:`, `done:`} {
		if !strings.Contains(body, key) {
			t.Errorf("report lacks %s", key)
		}
	}
	if strings.Contains(body, "VICTIM") {
		t.Error("the victim was not filled in")
	}
}

// Proves SPEC §13 (testing): /attack takes a host name of letters, digits,
// hyphens and dots, at most 253 bytes, and refuses anything else with 400.
func TestAttackRefusesAnythingButAHostName(t *testing.T) {
	h := Handler()
	long := strings.Repeat("a", 253)
	for _, v := range []string{long, "a", "Demo-1.example.test"} {
		if rec := get(t, h, "/attack?victim="+v); rec.Code != 200 {
			t.Errorf("victim %q: status %d, want 200", v, rec.Code)
		}
	}
	for _, v := range []string{
		"", long + "a", "a b", `"`, "a/b", "a:443", "a;b", "</script>", "a%00b", "a\\b", "a_b", "é.example.test", "a?b", "a#b", "[::1]",
	} {
		target := "/attack?victim=" + url.QueryEscape(v)
		if rec := get(t, h, target); rec.Code != 400 {
			t.Errorf("victim %q: status %d, want 400", v, rec.Code)
		}
	}
	if rec := get(t, h, "/attack"); rec.Code != 400 {
		t.Errorf("no victim: status %d, want 400", rec.Code)
	}
	body := get(t, h, "/attack?victim=a.example.test&victim=%22%3E").Body.String()
	if !strings.Contains(body, `const victim = "a.example.test";`) {
		t.Error("the first victim was not the one used")
	}
}

// FuzzValidHost: what /attack accepts is only letters, digits, hyphens and
// dots, and whatever it accepts the page carries as one JSON string.
func FuzzValidHost(f *testing.F) {
	for _, s := range []string{"demo.example.test", "", "a b", "\"</script>", strings.Repeat("a", 254)} {
		f.Add(s)
	}
	h := Handler()
	f.Fuzz(func(t *testing.T, s string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/attack?victim="+url.QueryEscape(s), nil))
		if ValidHost(s) {
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `const victim = "`+s+`";`) {
				t.Fatalf("valid host %q: status %d", s, rec.Code)
			}
			return
		}
		if rec.Code != 400 {
			t.Fatalf("host %q: status %d, want 400", s, rec.Code)
		}
		if len(s) > 0 && len(s) <= 253 {
			for i := 0; i < len(s); i++ {
				c := s[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
					return
				}
			}
			t.Fatalf("host %q was refused but is valid", s)
		}
	})
}

// Proves SPEC §13 (testing): /own tries a WebSocket and a fetch against the
// page's own origin, and reports both into the element with the fixed id; it
// names no other host.
func TestOwnPageUsesItsOwnOrigin(t *testing.T) {
	rec := get(t, Handler(), "/own")
	body := rec.Body.String()
	for _, want := range []string{`id="result"`, "location.host", `"/ws"`, `fetch("/echo")`, "report.done = true"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "victim") || strings.Contains(body, "example.test") {
		t.Error("the page names another host")
	}
}
