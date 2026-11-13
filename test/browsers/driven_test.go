//go:build browsers || realbrowsers

package browsers

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// step bounds one driver step: a load, a press, a protocol answer.
const step = 30 * time.Second

// tick is how often a driver looks again while it waits for a condition.
const tick = 20 * time.Millisecond

// driven is a headless browser a test steers.
type driven interface {
	Open(url string) error            // navigate and wait for the page to finish loading
	Press(selector string) error      // press the element by real input, and wait for the navigation it causes to finish
	URL() (string, error)             // the address the browser is on
	Source() (string, error)          // the page's HTML as the browser holds it
	Cookies() ([]drivenCookie, error) // every cookie, HttpOnly ones included
	Close()                           // ends the browser and removes its profile; safe to call twice
}

// drivenCookie is one cookie as the browser holds it.
type drivenCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite"`
}

// waitFor polls cond under a deadline; it returns an error naming what.
func waitFor(within time.Duration, what string, cond func() bool) error {
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s", within, what)
		}
		time.Sleep(tick)
	}
	return nil
}

// browserProc is a started browser in its own process group.
type browserProc struct {
	cmd    *exec.Cmd
	stderr syncBuffer
	once   sync.Once
	onStop []func()
}

// startProc starts cmd in its own process group and registers its end.
func startProc(t *testing.T, cmd *exec.Cmd) *browserProc {
	t.Helper()
	p := &browserProc{cmd: cmd}
	cmd.Stdout, cmd.Stderr = io.Discard, &p.stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", cmd.Path, err)
	}
	t.Cleanup(p.stop)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("browser stderr (tail):\n%s", tail(p.stderr.String(), 3000))
		}
	})
	return p
}

// stop kills the whole group, then runs the closers; it is safe to call twice.
func (p *browserProc) stop() {
	p.once.Do(func() {
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		p.cmd.Wait()
		for _, f := range p.onStop {
			f()
		}
	})
}

// ---- Chromium: the DevTools protocol over a pipe ----

// devMsg is one message of the DevTools protocol.
type devMsg struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
}

type chromiumDriver struct {
	proc    *browserProc
	w       *os.File
	mu      sync.Mutex
	id      int
	wait    map[int]chan devMsg
	events  chan devMsg
	target  string
	session string
}

// startChromiumTrusting starts Chromium as chromiumCmdTrusting does, with
// its remote protocol on file descriptors 3 and 4.
func startChromiumTrusting(t *testing.T, bin, proxyPort string, rootPEM []byte) driven {
	t.Helper()
	cmd := chromiumCmdTrusting(t, bin, "about:blank", proxyPort, rootPEM)
	cmd.Args = append(cmd.Args, "--remote-debugging-pipe")
	toBrowser, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r, fromBrowser, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.ExtraFiles = []*os.File{toBrowser, fromBrowser}
	c := &chromiumDriver{w: w, wait: map[int]chan devMsg{}, events: make(chan devMsg, 1000)}
	c.proc = startProc(t, cmd)
	toBrowser.Close()
	fromBrowser.Close()
	c.proc.onStop = append(c.proc.onStop, func() { w.Close(); r.Close() })
	go c.readLoop(r)
	t.Cleanup(c.Close)

	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := c.callInto("", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
		t.Fatal(err)
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := c.callInto("", "Target.attachToTarget", map[string]any{"targetId": created.TargetID, "flatten": true}, &attached); err != nil {
		t.Fatal(err)
	}
	c.target, c.session = created.TargetID, attached.SessionID
	for _, m := range []string{"Page.enable", "DOM.enable"} {
		if _, err := c.call(c.session, m, map[string]any{}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func (c *chromiumDriver) readLoop(r io.Reader) {
	br := bufio.NewReader(r)
	for {
		b, err := br.ReadBytes(0)
		if err != nil {
			return
		}
		var m devMsg
		if json.Unmarshal(bytes.TrimSuffix(b, []byte{0}), &m) != nil {
			continue
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.wait[m.ID]
			delete(c.wait, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		select {
		case c.events <- m:
		default:
		}
	}
}

func (c *chromiumDriver) call(session, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.id++
	id := c.id
	ch := make(chan devMsg, 1)
	c.wait[id] = ch
	c.mu.Unlock()
	req := map[string]any{"id": id, "method": method, "params": params}
	if session != "" {
		req["sessionId"] = session
	}
	b, _ := json.Marshal(req)
	if _, err := c.w.Write(append(b, 0)); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		return m.Result, nil
	case <-time.After(step):
		return nil, fmt.Errorf("%s: no answer within %s", method, step)
	}
}

func (c *chromiumDriver) callInto(session, method string, params, out any) error {
	raw, err := c.call(session, method, params)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// forget drops the events that arrived so far.
func (c *chromiumDriver) forget() {
	for {
		select {
		case <-c.events:
		default:
			return
		}
	}
}

// loaded waits for the next load event of the page.
func (c *chromiumDriver) loaded() error {
	timeout := time.After(step)
	for {
		select {
		case m := <-c.events:
			if m.Method == "Page.loadEventFired" && m.SessionID == c.session {
				return nil
			}
		case <-timeout:
			return fmt.Errorf("no load event within %s", step)
		}
	}
}

func (c *chromiumDriver) Open(url string) error {
	c.forget()
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := c.callInto(c.session, "Page.navigate", map[string]any{"url": url}, &nav); err != nil {
		return err
	}
	if nav.ErrorText != "" {
		return fmt.Errorf("navigating: %s", nav.ErrorText)
	}
	return c.loaded()
}

func (c *chromiumDriver) rootNode() (int, error) {
	var d struct {
		Root struct {
			NodeID int `json:"nodeId"`
		} `json:"root"`
	}
	if err := c.callInto(c.session, "DOM.getDocument", map[string]any{"depth": 0}, &d); err != nil {
		return 0, err
	}
	return d.Root.NodeID, nil
}

func (c *chromiumDriver) Press(selector string) error {
	root, err := c.rootNode()
	if err != nil {
		return err
	}
	var q struct {
		NodeID int `json:"nodeId"`
	}
	if err := c.callInto(c.session, "DOM.querySelector", map[string]any{"nodeId": root, "selector": selector}, &q); err != nil {
		return err
	}
	if q.NodeID == 0 {
		return fmt.Errorf("no element matches %q", selector)
	}
	var bm struct {
		Model struct {
			Content []float64 `json:"content"`
		} `json:"model"`
	}
	if err := c.callInto(c.session, "DOM.getBoxModel", map[string]any{"nodeId": q.NodeID}, &bm); err != nil {
		return err
	}
	ct := bm.Model.Content
	if len(ct) < 6 {
		return fmt.Errorf("element %q has no box", selector)
	}
	x, y := (ct[0]+ct[4])/2, (ct[1]+ct[5])/2
	c.forget()
	for _, typ := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		ev := map[string]any{"type": typ, "x": x, "y": y, "button": "left", "clickCount": 1}
		if typ == "mouseMoved" {
			ev["button"], ev["clickCount"] = "none", 0
		}
		if _, err := c.call(c.session, "Input.dispatchMouseEvent", ev); err != nil {
			return err
		}
	}
	return c.loaded()
}

func (c *chromiumDriver) URL() (string, error) {
	var info struct {
		TargetInfo struct {
			URL string `json:"url"`
		} `json:"targetInfo"`
	}
	if err := c.callInto("", "Target.getTargetInfo", map[string]any{"targetId": c.target}, &info); err != nil {
		return "", err
	}
	return info.TargetInfo.URL, nil
}

func (c *chromiumDriver) Source() (string, error) {
	root, err := c.rootNode()
	if err != nil {
		return "", err
	}
	var h struct {
		OuterHTML string `json:"outerHTML"`
	}
	if err := c.callInto(c.session, "DOM.getOuterHTML", map[string]any{"nodeId": root}, &h); err != nil {
		return "", err
	}
	return h.OuterHTML, nil
}

func (c *chromiumDriver) Cookies() ([]drivenCookie, error) {
	var l struct {
		Cookies []drivenCookie `json:"cookies"`
	}
	if err := c.callInto("", "Storage.getCookies", map[string]any{}, &l); err != nil {
		return nil, err
	}
	return l.Cookies, nil
}

func (c *chromiumDriver) Close() { c.proc.stop() }

// ---- Firefox: Marionette ----

type firefoxDriver struct {
	proc *browserProc
	conn net.Conn
	br   *bufio.Reader
	id   int
}

// startFirefoxTrusting starts Firefox as firefoxCmdTrusting does, with
// Marionette on a port the browser chooses and writes into its profile.
func startFirefoxTrusting(t *testing.T, bin, proxyPort string, rootPEM []byte) driven {
	t.Helper()
	cmd := firefoxCmdTrusting(t, bin, "about:blank", proxyPort, rootPEM)
	profile := ""
	for i, a := range cmd.Args {
		if a == "--profile" && i+1 < len(cmd.Args) {
			profile = cmd.Args[i+1]
		}
	}
	if profile == "" {
		t.Fatal("firefoxCmdTrusting names no profile")
	}
	f, err := os.OpenFile(filepath.Join(profile, "user.js"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(`user_pref("marionette.enabled", true);` + "\n" + `user_pref("marionette.port", 0);` + "\n" +
		// A page of JSON is shown as text, so that a test reads it from the page's source.
		`user_pref("devtools.jsonview.enabled", false);` + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	cmd.Args = append(cmd.Args, "--marionette")
	d := &firefoxDriver{proc: startProc(t, cmd)}
	t.Cleanup(d.Close)

	var port string
	if err := waitFor(step, "Firefox to name its Marionette port", func() bool {
		b, err := os.ReadFile(filepath.Join(profile, "MarionetteActivePort"))
		port = strings.TrimSpace(string(b))
		return err == nil && port != "" && port != "0"
	}); err != nil {
		t.Fatal(err)
	}
	if err := waitFor(step, "Marionette to accept a connection", func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			return false
		}
		d.conn = c
		return true
	}); err != nil {
		t.Fatal(err)
	}
	d.proc.onStop = append(d.proc.onStop, func() { d.conn.Close() })
	d.br = bufio.NewReader(d.conn)
	if _, err := d.read(); err != nil { // the greeting
		t.Fatal(err)
	}
	if _, err := d.call("WebDriver:NewSession", map[string]any{"capabilities": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *firefoxDriver) read() ([]byte, error) {
	d.conn.SetReadDeadline(time.Now().Add(step))
	num, err := d.br.ReadString(':')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSuffix(num, ":"))
	if err != nil || n < 0 || n > 16<<20 {
		return nil, errors.New("marionette: bad message length")
	}
	buf := make([]byte, n)
	_, err = io.ReadFull(d.br, buf)
	return buf, err
}

func (d *firefoxDriver) call(cmd string, params any) (json.RawMessage, error) {
	d.id++
	b, _ := json.Marshal([]any{0, d.id, cmd, params})
	d.conn.SetWriteDeadline(time.Now().Add(step))
	if _, err := fmt.Fprintf(d.conn, "%d:%s", len(b), b); err != nil {
		return nil, err
	}
	for {
		raw, err := d.read()
		if err != nil {
			return nil, fmt.Errorf("%s: %v", cmd, err)
		}
		var r []json.RawMessage
		if json.Unmarshal(raw, &r) != nil || len(r) != 4 {
			continue
		}
		var id int
		json.Unmarshal(r[1], &id)
		if id != d.id {
			continue
		}
		if string(r[2]) != "null" {
			return nil, fmt.Errorf("%s: %s", cmd, r[2])
		}
		return r[3], nil
	}
}

// value unwraps a result that is the value itself or {"value": ...}.
func value(raw json.RawMessage, out any) error {
	var w struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &w) == nil && w.Value != nil {
		return json.Unmarshal(w.Value, out)
	}
	return json.Unmarshal(raw, out)
}

func (d *firefoxDriver) Open(url string) error {
	_, err := d.call("WebDriver:Navigate", map[string]any{"url": url})
	return err
}

func (d *firefoxDriver) Press(selector string) error {
	raw, err := d.call("WebDriver:FindElement", map[string]any{"using": "css selector", "value": selector})
	if err != nil {
		return err
	}
	var el map[string]string
	if err := value(raw, &el); err != nil {
		return err
	}
	for _, id := range el {
		// ElementClick sends real mouse events and returns once the
		// navigation it causes has finished loading.
		_, err := d.call("WebDriver:ElementClick", map[string]any{"id": id})
		return err
	}
	return fmt.Errorf("no element matches %q", selector)
}

func (d *firefoxDriver) URL() (string, error) {
	raw, err := d.call("WebDriver:GetCurrentURL", map[string]any{})
	if err != nil {
		return "", err
	}
	var s string
	err = value(raw, &s)
	return s, err
}

func (d *firefoxDriver) Source() (string, error) {
	raw, err := d.call("WebDriver:GetPageSource", map[string]any{})
	if err != nil {
		return "", err
	}
	var s string
	err = value(raw, &s)
	return s, err
}

func (d *firefoxDriver) Cookies() ([]drivenCookie, error) {
	raw, err := d.call("WebDriver:GetCookies", map[string]any{})
	if err != nil {
		return nil, err
	}
	var l []drivenCookie
	err = value(raw, &l)
	return l, err
}

func (d *firefoxDriver) Close() { d.proc.stop() }
