package blue

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §8: blue sees Authorization and cookies and must neither log nor store them: a token sent in Authorization, a Cookie, the path, the query and the body is in no log line of blue's and in no file of its state directory, whether the request was passed on or answered by blue itself.
func TestRequestCarriesNothingIntoLogOrState(t *testing.T) {
	const token = "TOKEN-7f3a9c1e5b2d4a60"
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	t.Cleanup(svc.Close)
	dir := newState(t)
	f := startFixture(t, fixtureOpts{state: dir})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.AccessOpen, port), static("www.example.test", grant.AccessOpen, port))
	f.waitServing("app.example.test", "www.example.test")

	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			c := f.client("app.example.test", p.h2)
			send := func(host string) int {
				req, err := http.NewRequest("POST", "https://app.example.test/path-"+token+"/x?q="+token, strings.NewReader("body="+token))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Cookie", "session="+token)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if host != "" {
					req.Host = host
				}
				resp, _ := do(t, c, req)
				return resp.StatusCode
			}
			// Passed on to the service.
			if s := send(""); s != 200 {
				t.Fatalf("status %d; want the service's 200", s)
			}
			// Answered by blue itself, with an entry in its log: the host is
			// not the name the handshake was for.
			if s := send("www.example.test"); s != http.StatusMisdirectedRequest {
				t.Fatalf("status %d; want 421", s)
			}
		})
	}

	lines := f.log.all()
	if len(f.answeredByBlue()) == 0 {
		t.Fatal("blue logged none of its own answers; the log check proves nothing")
	}
	for _, l := range lines {
		if strings.Contains(l, token) {
			t.Errorf("a log line carries what a request carried: %q", l)
		}
	}
	err := filepath.WalkDir(dir.Path(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), token) {
			t.Errorf("%s holds what a request carried", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
