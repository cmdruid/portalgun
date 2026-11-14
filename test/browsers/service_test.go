//go:build browsers

package browsers

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// service is the local service the name leads to, and a record of what it saw.
type service struct {
	mu      sync.Mutex
	small   []seen // /small requests
	forged  []string
	probed  bool
	press   pressRecord
	results chan []byte
	links   []linkRequest            // requests that reached the link name
	probes  []linkRequest            // requests to the probe paths of the open name
	byHost  map[string][]linkRequest // every request of a wildcard world, by the name it was made for
}

// linkRequest is one request the service received on the link name.
type linkRequest struct {
	Path   string
	Method string
	Header http.Header
}

// pressRecord is what the service saw of the form page and what follows it.
type pressRecord struct {
	Posts   []map[string]string // headers of each POST, by name
	Landing []string            // the Cookie header of each request for the landing page
}

// seen is what the service saw of one request.
type seen struct {
	Host  string `json:"host"`
	Proto string `json:"xForwardedProto"`
}

func newService() *service { return &service{results: make(chan []byte, 4)} }

// reset forgets what an earlier browser did.
func (s *service) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.small, s.forged, s.probed, s.press, s.links, s.probes = nil, nil, false, pressRecord{}, nil, nil
	s.byHost = nil
	for len(s.results) > 0 {
		<-s.results
	}
}

// payload is one websocket message with the kind of frame it came in.
type payload struct {
	kind byte
	data []byte
}

// frames is a codec that keeps text and binary frames what they were.
var frames = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		p := v.(payload)
		return p.data, p.kind, nil
	},
	Unmarshal: func(data []byte, kind byte, v any) error {
		*v.(*payload) = payload{kind, append([]byte(nil), data...)}
		return nil
	},
}

func (s *service) handler() http.Handler {
	open, sibling, link := s.nameHandler(), s.siblingHandler(), s.linkHandler()
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch hostOf(r) {
		case siblingName:
			sibling.ServeHTTP(rw, r)
		case linkGateName:
			link.ServeHTTP(rw, r)
		default:
			open.ServeHTTP(rw, r)
		}
	})
}

// hostOf is the name a request was made for, without a port.
func hostOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		return r.Host
	}
	return host
}

// linkHandler serves a link name: it records what reaches it.
func (s *service) linkHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.links = append(s.links, linkRequest{Path: r.URL.Path, Method: r.Method, Header: r.Header.Clone()})
		s.mu.Unlock()
		rw.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/ws":
			echo().ServeHTTP(rw, r)
		case "/own":
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(rw, ownPage)
		case "/own-get", "/own-post":
			io.WriteString(rw, "own-ok")
		case "/sw-page":
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(rw, workerPage)
		case "/sw.js":
			rw.Header().Set("Content-Type", "text/javascript")
			io.WriteString(rw, workerScript)
		default:
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(rw, `<!doctype html><meta charset="utf-8"><title>service</title><p>service-page-ok</p>`)
		}
	})
}

// echo is the websocket that sends every message back.
func echo() http.Handler {
	return websocket.Handler(func(ws *websocket.Conn) {
		ws.MaxPayloadBytes = 1 << 20
		// The library closes only the connection when a handler returns;
		// Close also sends the close frame the browser waits for.
		defer ws.Close()
		for {
			var p payload
			if err := frames.Receive(ws, &p); err != nil {
				return
			}
			if err := frames.Send(ws, p); err != nil {
				return
			}
		}
	})
}

// linkRequests is a copy of what the service received on the link name.
func (s *service) linkRequests() []linkRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]linkRequest(nil), s.links...)
}

// probe records a request to one of the open name's probe paths: what a
// request made by a page on a sibling looks like when nothing refuses it.
func (s *service) probe(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes = append(s.probes, linkRequest{Path: r.URL.Path, Method: r.Method, Header: r.Header.Clone()})
}

// probeRequests is a copy of what the open name's probe paths received.
func (s *service) probeRequests() []linkRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]linkRequest(nil), s.probes...)
}

// nameHandler serves the open name.
func (s *service) nameHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(rw, page)
	})
	mux.HandleFunc("/ping", func(rw http.ResponseWriter, r *http.Request) {
		io.WriteString(rw, "pong")
	})
	mux.HandleFunc("/small", func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.small = append(s.small, seen{r.Host, r.Header.Get("X-Forwarded-Proto")})
		s.mu.Unlock()
		rw.Header().Set("Cache-Control", "no-store")
		io.WriteString(rw, "small")
	})
	mux.HandleFunc("/echo", func(rw http.ResponseWriter, r *http.Request) {
		// The service speaks HTTP/1.1: the body is read whole before any answer.
		b, _ := io.ReadAll(r.Body)
		rw.Header().Set("Cache-Control", "no-store")
		rw.Write(b)
	})
	mux.HandleFunc("/stream", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "text/plain")
		for i := 0; i < 5; i++ {
			if i > 0 {
				select {
				case <-time.After(300 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			io.WriteString(rw, "chunk"+string(rune('0'+i))+"\n")
			rw.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/slow", func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
			return
		}
		rw.Header().Set("Cache-Control", "no-store")
		io.WriteString(rw, "slow answer")
	})
	mux.HandleFunc("/ws", func(rw http.ResponseWriter, r *http.Request) {
		s.probe(r)
		echo().ServeHTTP(rw, r)
	})
	for _, p := range []string{"/victim", "/.portalgun/link", "/.portalgun/logout"} {
		mux.HandleFunc(p, func(rw http.ResponseWriter, r *http.Request) {
			s.probe(r)
			rw.Header().Set("Cache-Control", "no-store")
			io.WriteString(rw, "probed")
		})
	}
	mux.HandleFunc("/upgrade-probe", func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.probed = true
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-portalgun-") {
				s.forged = append(s.forged, k)
			}
		}
		s.mu.Unlock()
		rw.Header().Set("Cache-Control", "no-store")
		io.WriteString(rw, "probed")
	})
	mux.HandleFunc("/press", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Referrer-Policy", "no-referrer")
		rw.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
		if r.Method == http.MethodPost {
			got := map[string]string{}
			for _, h := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User", "Cookie"} {
				got[h] = r.Header.Get(h)
			}
			s.mu.Lock()
			s.press.Posts = append(s.press.Posts, got)
			s.mu.Unlock()
			rw.Header().Set("Set-Cookie", "__Host-gate.pressed=1; Path=/; Secure; HttpOnly; SameSite=Lax")
			http.Redirect(rw, r, "/pressed", http.StatusSeeOther)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(rw, `<!doctype html><meta charset="utf-8"><title>press</title>`+
			`<form method="post" action="/press"><input type="hidden" name="t" value="abc"><button type="submit">Continue</button></form>`)
	})
	mux.HandleFunc("/pressed", func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.press.Landing = append(s.press.Landing, r.Header.Get("Cookie"))
		s.mu.Unlock()
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(rw, `<!doctype html><meta charset="utf-8"><title>pressed</title><p>landed-ok</p>`)
	})
	mux.HandleFunc("/result", func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		select {
		case s.results <- b:
		default:
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// pressed is a copy of what the service saw of the form page.
func (s *service) pressed() pressRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pressRecord{Posts: append([]map[string]string(nil), s.press.Posts...), Landing: append([]string(nil), s.press.Landing...)}
}

// observed is what the service saw, as JSON for the failure report.
func (s *service) observed() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"small": s.small, "forged": s.forged, "probed": s.probed})
	return string(b)
}

// page is what the browser loads; its script runs the cases and posts the
// results to /result. It makes same-origin requests only.
const page = `<!doctype html>
<meta charset="utf-8">
<title>gate</title>
<body>gate
<script>
"use strict";
const r = {errors: {}, ran: []};
const hex = buf => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
async function sha(bytes) { return hex(await crypto.subtle.digest("SHA-256", bytes)); }
async function run(name, fn) {
  r.ran.push(name);
  try { await fn(); } catch (e) { r.errors[name] = String(e && e.message || e); }
}

async function wsCase() {
  const texts = ["one", "two", "three"];
  const bin = new Uint8Array(70000);
  for (let i = 0; i < bin.length; i++) bin[i] = (i * 7 + 3) % 251;
  return new Promise((resolve, reject) => {
    const ws = new WebSocket("wss://" + location.host + "/ws");
    ws.binaryType = "arraybuffer";
    const got = [];
    const timer = setTimeout(() => reject(new Error("websocket timed out after " + got.length + " messages")), 30000);
    ws.onopen = () => { for (const t of texts) ws.send(t); ws.send(bin); };
    ws.onmessage = e => { got.push(e.data); if (got.length === 4) ws.close(1000, "done"); };
    ws.onerror = () => { clearTimeout(timer); reject(new Error("websocket error")); };
    ws.onclose = e => {
      clearTimeout(timer);
      const b = got[3] instanceof ArrayBuffer ? new Uint8Array(got[3]) : null;
      r.ws = {
        count: got.length,
        textsOK: texts.every((t, i) => got[i] === t),
        binaryOK: !!b && b.length === bin.length && b.every((v, i) => v === bin[i]),
        code: e.code, wasClean: e.wasClean,
      };
      resolve();
    };
  });
}

async function main() {
  r.location = location.href;
  r.secure = isSecureContext;
  await run("fetch", async () => {
    const resp = await fetch("/small?first=1", {cache: "no-store"});
    r.fetch = {status: resp.status, body: await resp.text()};
  });
  await run("post", async () => {
    const body = new Uint8Array(200000);
    for (let i = 0; i < body.length; i++) body[i] = (i * 31 + 7) & 255;
    const resp = await fetch("/echo", {method: "POST", body, cache: "no-store"});
    const back = await resp.arrayBuffer();
    r.post = {status: resp.status, sent: await sha(body), got: await sha(back), length: back.byteLength};
  });
  await run("stream", async () => {
    const t0 = performance.now();
    const resp = await fetch("/stream", {cache: "no-store"});
    const reader = resp.body.getReader();
    const times = []; let text = "";
    const dec = new TextDecoder();
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      times.push(Math.round(performance.now() - t0));
      text += dec.decode(value, {stream: true});
    }
    r.stream = {times, text};
  });
  await run("slow", async () => {
    const t0 = performance.now();
    const resp = await fetch("/slow", {cache: "no-store"});
    r.slow = {status: resp.status, body: await resp.text(), ms: Math.round(performance.now() - t0)};
  });
  await run("websocket", wsCase);
  await run("reuse", async () => {
    let ok = 0;
    for (let i = 0; i < 20; i++) {
      const resp = await fetch("/small?reuse=" + i, {cache: "no-store"});
      if (resp.status === 200 && (await resp.text()) === "small") ok++;
    }
    r.reuse = {ok};
  });
  await run("forged", async () => {
    const resp = await fetch("/upgrade-probe", {headers: {"X-Portalgun-Link": "forged"}, cache: "no-store"});
    r.forged = {status: resp.status};
  });
  await run("protocols", async () => {
    r.protocols = performance.getEntriesByType("resource")
      .filter(e => !e.name.endsWith("/result"))
      .map(e => ({path: new URL(e.name).pathname + new URL(e.name).search, proto: e.nextHopProtocol}));
  });
  await fetch("/result", {method: "POST", body: JSON.stringify(r)});
}
main().catch(async e => {
  r.errors.main = String(e && e.message || e);
  try { await fetch("/result", {method: "POST", body: JSON.stringify(r)}); } catch (_) {}
});
</script>
`
