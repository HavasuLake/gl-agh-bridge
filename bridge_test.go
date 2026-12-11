package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Produced independently by `openssl passwd -6 -salt Xy7Qp2Lm router-secret`
// (the same value the GL.iNet web UI computes with crypt() during login).
const (
	testSalt   = "Xy7Qp2Lm"
	testShadow = "$6$Xy7Qp2Lm$MExfaX/AWlIypE3qoW00FYq3VkvCuT9BYYgAU56Zx/qn0q313pmf6leeQGr6GCHSiFEvdW8qJBvgLjNnUeI.s/"
	bridgeUser = "admin"
	bridgePass = "correct-horse-battery"
)

// fakeRouter emulates GL.iNet's /rpc login and AdGuard Home in GL.iNet mode.
type fakeRouter struct {
	mu         sync.Mutex
	nonce      string
	validSid   string
	logins     int32
	sidCounter int
	rejectWith int    // status AdGuard uses for a bad session (403 or 302)
	hashMethod string // "" (old firmware, md5) or "sha256" (newer firmware)

	lastHeaders http.Header
	lastBody    string
	lastPath    string
	lastQuery   string
}

func (f *fakeRouter) rpc(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req.Method {
	case "challenge":
		f.nonce = fmt.Sprintf("nonce-%d", time.Now().UnixNano())
		res := map[string]any{"alg": 6, "salt": testSalt, "nonce": f.nonce}
		if f.hashMethod != "" {
			res["hash-method"] = f.hashMethod
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": res})
	case "login":
		// What the router does: md5(user:crypt(password,salt):nonce) using its shadow entry.
		var want string
		if f.hashMethod == "sha256" {
			sum := sha256.Sum256([]byte("root:" + testShadow + ":" + f.nonce))
			want = hex.EncodeToString(sum[:])
		} else {
			sum := md5.Sum([]byte("root:" + testShadow + ":" + f.nonce))
			want = hex.EncodeToString(sum[:])
		}
		if req.Params["username"] != "root" || req.Params["hash"] != want {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1,
				"error": map[string]any{"code": -32000, "message": "Access denied"}})
			return
		}
		atomic.AddInt32(&f.logins, 1)
		f.sidCounter++
		f.validSid = fmt.Sprintf("sid-%d", f.sidCounter)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"sid": f.validSid}})
	}
}

func (f *fakeRouter) adguard(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.lastHeaders = r.Header.Clone()
	f.lastBody = string(body)
	f.lastPath = r.URL.Path
	f.lastQuery = r.URL.RawQuery
	valid := f.validSid
	reject := f.rejectWith
	f.mu.Unlock()

	c, err := r.Cookie("Admin-Token")
	if err != nil || c.Value != valid {
		if reject == http.StatusFound {
			http.Redirect(w, r, "/#/login", http.StatusFound)
			return
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "agh_internal", Value: "secret"})
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/control/status":
		_, _ = io.WriteString(w, `{"version":"v0.107.73","running":true}`)
	default:
		_ = json.NewEncoder(w).Encode(map[string]string{"echo": string(body)})
	}
}

// expire makes AdGuard reject the current router session (like a GL timeout).
func (f *fakeRouter) expire() {
	f.mu.Lock()
	f.validSid = "expired"
	f.mu.Unlock()
}

type env struct {
	t      *testing.T
	router *fakeRouter
	bridge *httptest.Server
	gate   *Gate
	gl     *GLAuth
}

func newEnv(t *testing.T, reject int) *env {
	t.Helper()
	fr := &fakeRouter{rejectWith: reject}
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", fr.rpc)
	mux.HandleFunc("/control/", fr.adguard)
	mux.HandleFunc("/cgi-bin/", func(w http.ResponseWriter, r *http.Request) { t.Errorf("router path %s reached", r.URL.Path) })
	up := httptest.NewServer(mux)
	t.Cleanup(up.Close)

	dir := t.TempDir()
	shadow := filepath.Join(dir, "shadow")
	if err := os.WriteFile(shadow, []byte("daemon:*:0:0:99999:7:::\nroot:"+testShadow+":19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.BridgeUser, cfg.BridgePassword = bridgeUser, bridgePass
	cfg.RPCURL = up.URL + "/rpc"
	cfg.AdGuardURL = up.URL
	cfg.ShadowFile = shadow

	log := NewLogger("silent")
	gl := NewGLAuth(&cfg, log)
	gl.minInterval = 0
	u, _ := url.Parse(cfg.AdGuardURL)
	gate := NewGate(&cfg, NewProxy(u, gl, log), log)
	b := httptest.NewServer(gate)
	t.Cleanup(b.Close)
	return &env{t: t, router: fr, bridge: b, gate: gate, gl: gl}
}

func (e *env) do(method, path, body string, mod func(*http.Request)) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(method, e.bridge.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if mod != nil {
		mod(req)
	}
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func basic(user, pass string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, pass) }
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestRequiresAuthentication(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	resp := e.do("GET", "/control/status", "", nil)
	readAll(t, resp)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("got %d, want 401 with Basic challenge", resp.StatusCode)
	}
	if e.router.lastPath != "" {
		t.Fatal("unauthenticated request reached AdGuard")
	}
	resp = e.do("GET", "/control/status", "", basic(bridgeUser, "wrong"))
	readAll(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("wrong password: got %d", resp.StatusCode)
	}
	resp = e.do("GET", "/control/status", "", basic("root", bridgePass))
	readAll(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("wrong user: got %d", resp.StatusCode)
	}
}

func TestBasicAuthForwardsWithRouterSession(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	resp := e.do("GET", "/control/status?x=1", "", func(r *http.Request) {
		r.SetBasicAuth(bridgeUser, bridgePass)
		r.Header.Set("Cookie", "Admin-Token=forged; other=1")
		r.Header.Set("X-Forwarded-For", "1.2.3.4")
		r.Header.Set("Origin", "http://evil.example")
	})
	body := readAll(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "v0.107.73") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	h := e.router.lastHeaders
	if h.Get("Authorization") != "" {
		t.Error("app credentials were forwarded to AdGuard")
	}
	if got := h.Values("Cookie"); len(got) != 1 || got[0] != "Admin-Token=sid-1" {
		t.Errorf("upstream cookies = %v, want only the bridge's router session", got)
	}
	if h.Get("X-Forwarded-For") != "" || h.Get("Origin") != "" {
		t.Error("client-controlled headers were forwarded")
	}
	if e.router.lastQuery != "x=1" {
		t.Errorf("query = %q", e.router.lastQuery)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Error("upstream Set-Cookie leaked to the app")
	}
}

func TestOnlyControlPathsAreForwarded(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	for _, p := range []string{"/", "/rpc", "/cgi-bin/luci", "/control", "/control/../rpc", "/control//status", "/control/./status", "/control/%2e%2e/rpc"} {
		resp := e.do("GET", p, "", basic(bridgeUser, bridgePass))
		readAll(t, resp)
		if resp.StatusCode != 404 {
			t.Errorf("%s: got %d, want 404", p, resp.StatusCode)
		}
	}
	if n := atomic.LoadInt32(&e.router.logins); n != 0 {
		t.Errorf("router logins = %d, want 0", n)
	}
}

func TestCookieLoginFlow(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	resp := e.do("POST", "/control/login", `{"name":"admin","password":"nope"}`, nil)
	readAll(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("bad login: got %d", resp.StatusCode)
	}
	resp = e.do("POST", "/control/login", fmt.Sprintf(`{"name":%q,"password":%q}`, bridgeUser, bridgePass), nil)
	readAll(t, resp)
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
	}
	if resp.StatusCode != 200 || session == nil || !session.HttpOnly {
		t.Fatalf("login: got %d, cookie %v", resp.StatusCode, session)
	}
	withCookie := func(r *http.Request) { r.AddCookie(session) }
	resp = e.do("GET", "/control/status", "", withCookie)
	readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("with session: got %d", resp.StatusCode)
	}
	if got := e.router.lastHeaders.Values("Cookie"); len(got) != 1 || strings.Contains(got[0], session.Value) {
		t.Errorf("app session cookie forwarded upstream: %v", got)
	}
	readAll(t, e.do("GET", "/control/logout", "", withCookie))
	resp = e.do("GET", "/control/status", "", withCookie)
	readAll(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("after logout: got %d", resp.StatusCode)
	}
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	now := time.Now()
	e.gate.now = func() time.Time { return now }
	resp := e.do("POST", "/control/login", fmt.Sprintf(`{"name":%q,"password":%q}`, bridgeUser, bridgePass), nil)
	readAll(t, resp)
	c := resp.Cookies()[0]
	now = now.Add(31 * 24 * time.Hour)
	resp = e.do("GET", "/control/status", "", func(r *http.Request) { r.AddCookie(c) })
	readAll(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("expired session: got %d", resp.StatusCode)
	}
}

func TestLockoutAfterRepeatedFailures(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	for i := 0; i < maxFailures; i++ {
		readAll(t, e.do("GET", "/control/status", "", basic(bridgeUser, "wrong")))
	}
	resp := e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
	readAll(t, resp)
	if resp.StatusCode != 429 {
		t.Fatalf("correct password during lockout: got %d, want 429", resp.StatusCode)
	}
	resp = e.do("POST", "/control/login", fmt.Sprintf(`{"name":%q,"password":%q}`, bridgeUser, bridgePass), nil)
	readAll(t, resp)
	if resp.StatusCode != 429 {
		t.Fatalf("login during lockout: got %d, want 429", resp.StatusCode)
	}
	now := time.Now().Add(lockoutPeriod + time.Minute)
	e.gate.now = func() time.Time { return now }
	resp = e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
	readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("after lockout: got %d", resp.StatusCode)
	}
}

func TestReauthenticatesAndRetriesWithBody(t *testing.T) {
	for _, reject := range []int{http.StatusForbidden, http.StatusFound} {
		t.Run(fmt.Sprint(reject), func(t *testing.T) {
			e := newEnv(t, reject)
			readAll(t, e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass)))
			e.router.expire()
			payload := `{"url":"https://example.com/list.txt","name":"x"}`
			resp := e.do("POST", "/control/filtering/add_url", payload, func(r *http.Request) {
				r.SetBasicAuth(bridgeUser, bridgePass)
				r.Header.Set("Content-Type", "application/json")
			})
			body := readAll(t, resp)
			if resp.StatusCode != 200 || !strings.Contains(body, "example.com") {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
			if e.router.lastBody != payload {
				t.Errorf("retried body = %q", e.router.lastBody)
			}
			if n := atomic.LoadInt32(&e.router.logins); n != 2 {
				t.Errorf("logins = %d, want 2", n)
			}
		})
	}
}

func TestConcurrentExpiryLogsInOnce(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	readAll(t, e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass)))
	e.router.expire()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
			readAll(t, resp)
			if resp.StatusCode != 200 {
				t.Errorf("got %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if n := atomic.LoadInt32(&e.router.logins); n != 2 {
		t.Errorf("logins = %d, want 2 (one at start, one after expiry)", n)
	}
}

func TestPersistentRejectionGives502(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	// AdGuard that never accepts any session (e.g. wrong ADGUARD_URL).
	never := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	}))
	defer never.Close()
	u, _ := url.Parse(never.URL)
	e.gate.next = NewProxy(u, e.gl, NewLogger("silent"))
	resp := e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
	body := readAll(t, resp)
	if resp.StatusCode != 502 || !strings.Contains(body, "selftest") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestShadowMismatchFailsLogin(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	if err := os.WriteFile(e.gl.shadowFile, []byte("root:$6$OtherSalt$abc:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
	readAll(t, resp)
	if resp.StatusCode != 502 {
		t.Fatalf("got %d, want 502", resp.StatusCode)
	}
	if _, err := e.gl.Refresh(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadShadowHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "shadow")
	_ = os.WriteFile(p, []byte("root:!:1::::::\nbob:$1$ab$cd:1::::::\n"), 0o600)
	if _, err := readShadowHash(p, "root"); err == nil {
		t.Error("locked account accepted")
	}
	if h, err := readShadowHash(p, "bob"); err != nil || h != "$1$ab$cd" {
		t.Errorf("bob: %q %v", h, err)
	}
	if _, err := readShadowHash(p, "nobody"); err == nil {
		t.Error("missing user accepted")
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.conf")
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	cfg, warn, err := LoadConfig(write("# comment\nBRIDGE_USER = me\nBRIDGE_PASSWORD=\"long enough pass\"\nLISTEN=192.168.8.1:3001\n"))
	if err != nil || cfg.BridgeUser != "me" || cfg.BridgePassword != "long enough pass" || cfg.Listen != "192.168.8.1:3001" || len(warn) != 0 {
		t.Fatalf("cfg=%+v warn=%v err=%v", cfg, warn, err)
	}
	for _, bad := range []string{
		"BRIDGE_PASSWORD=short\n",
		"BRIDGE_PASSWORD=long enough pass\nTYPO=1\n",
		"BRIDGE_PASSWORD=long enough pass\nADGUARD_URL=ftp://x\n",
		"BRIDGE_PASSWORD=long enough pass\nnot a pair\n",
	} {
		if _, _, err := LoadConfig(write(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	p := write("BRIDGE_PASSWORD=long enough pass\n")
	_ = os.Chmod(p, 0o644)
	if _, warn, _ := LoadConfig(p); len(warn) == 0 {
		t.Error("no warning for world-readable config")
	}
}

func TestSelftest(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	u, _ := url.Parse(e.gl.rpcURL)
	p := filepath.Join(t.TempDir(), "bridge.conf")
	conf := fmt.Sprintf("BRIDGE_PASSWORD=%s\nRPC_URL=%s\nADGUARD_URL=http://%s\nSHADOW_FILE=%s\n",
		bridgePass, e.gl.rpcURL, u.Host, e.gl.shadowFile)
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := selftest(p); code != 0 {
		t.Fatalf("selftest exit code %d, want 0", code)
	}
}

func TestLoopbackTLSOnly(t *testing.T) {
	tlsOf := func(u string) bool {
		tr := newHTTPClient(u, time.Second).Transport.(*http.Transport)
		return tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify
	}
	if !tlsOf("https://127.0.0.1/rpc") || !tlsOf("https://localhost:3000") || !tlsOf("https://[::1]/rpc") {
		t.Error("loopback https should accept the router's self-signed certificate")
	}
	if tlsOf("https://192.168.8.1/rpc") || tlsOf("https://example.com") || tlsOf("http://127.0.0.1") {
		t.Error("certificate checks must stay on for non-loopback hosts")
	}
}

func TestRPCRedirectHint(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("https://127.0.0.1/rpc", http.StatusMovedPermanently))
	defer srv.Close()
	cfg := defaultConfig()
	cfg.RPCURL = srv.URL + "/rpc"
	g := NewGLAuth(&cfg, NewLogger("silent"))
	_, err := g.Refresh(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "RPC_URL=https://") {
		t.Fatalf("err = %v", err)
	}
}

func TestSHA256HashMethod(t *testing.T) {
	e := newEnv(t, http.StatusForbidden)
	e.router.hashMethod = "sha256"
	resp := e.do("GET", "/control/status", "", basic(bridgeUser, bridgePass))
	body := readAll(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "v0.107.73") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestChallengeHash(t *testing.T) {
	// Known digests of "abc".
	for method, want := range map[string]string{
		"":       "900150983cd24fb0d6963f7d28e17f72",
		"md5":    "900150983cd24fb0d6963f7d28e17f72",
		"sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		"SHA256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if got, err := challengeHash(method, "abc"); err != nil || got != want {
			t.Errorf("%q: got %q %v", method, got, err)
		}
	}
	if _, err := challengeHash("sha512", "abc"); err == nil {
		t.Error("unsupported method accepted")
	}
}
