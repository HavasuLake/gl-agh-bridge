package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// TokenSource hands out a GL.iNet session id (the "Admin-Token" cookie value).
type TokenSource interface {
	// Token returns the current session id, or "" if there is none yet.
	Token() string
	// Refresh logs in again, unless the current token already differs from
	// stale (someone else refreshed it meanwhile). It returns the token to use.
	Refresh(ctx context.Context, stale string) (string, error)
}

var errLoginBackoff = errors.New("router login failed recently; waiting before retrying")

// GLAuth logs in to the GL.iNet JSON-RPC API.
//
// The GL.iNet login is a challenge/response:
//
//	challenge(username)            -> alg, salt, nonce, hash-method
//	cipher = crypt(password, "$alg$salt$")
//	login(username, H(username:cipher:nonce)) -> sid
//
// H is md5 on older firmware and sha256 when the challenge says
// "hash-method": "sha256" (newer 4.x firmware).
//
// crypt(password, "$alg$salt$") is exactly the hash stored in /etc/shadow,
// so when the bridge runs on the router itself it can answer the challenge
// from /etc/shadow and never needs to know or store the router password.
type GLAuth struct {
	rpcURL      string
	user        string
	shadowFile  string
	client      *http.Client
	minInterval time.Duration
	log         *Logger

	mu        sync.Mutex
	sid       string
	lastLogin time.Time
}

func NewGLAuth(cfg *Config, log *Logger) *GLAuth {
	return &GLAuth{
		rpcURL:      cfg.RPCURL,
		user:        cfg.RouterUser,
		shadowFile:  cfg.ShadowFile,
		client:      newHTTPClient(cfg.RPCURL, 15*time.Second),
		minInterval: 5 * time.Second,
		log:         log,
	}
}

func (g *GLAuth) Token() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sid
}

func (g *GLAuth) Refresh(ctx context.Context, stale string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sid != "" && g.sid != stale {
		return g.sid, nil
	}
	if !g.lastLogin.IsZero() && time.Since(g.lastLogin) < g.minInterval {
		if g.sid != "" {
			return g.sid, nil
		}
		return "", errLoginBackoff
	}
	g.lastLogin = time.Now()
	sid, err := g.login(ctx)
	if err != nil {
		g.sid = ""
		g.log.Errorf("router login failed: %v", err)
		return "", err
	}
	g.sid = sid
	g.log.Infof("logged in to the router as %s", g.user)
	return sid, nil
}

func (g *GLAuth) login(ctx context.Context) (string, error) {
	var ch struct {
		Alg        int    `json:"alg"`
		Salt       string `json:"salt"`
		Nonce      string `json:"nonce"`
		HashMethod string `json:"hash-method"`
	}
	if err := g.call(ctx, "challenge", map[string]any{"username": g.user}, &ch); err != nil {
		return "", fmt.Errorf("challenge: %w", err)
	}
	if ch.Nonce == "" || ch.Salt == "" {
		return "", fmt.Errorf("challenge: router returned no salt or nonce")
	}
	stored, err := readShadowHash(g.shadowFile, g.user)
	if err != nil {
		return "", err
	}
	prefix := fmt.Sprintf("$%d$%s$", ch.Alg, ch.Salt)
	if strings.HasPrefix(ch.Salt, "$") { // some firmware sends the salt as "$6$abcdefgh"
		prefix = strings.TrimSuffix(ch.Salt, "$") + "$"
	}
	if !strings.HasPrefix(stored, prefix) {
		return "", fmt.Errorf("the password hash for %s in %s does not match the router's challenge (alg %d)",
			g.user, g.shadowFile, ch.Alg)
	}
	loginHash, err := challengeHash(ch.HashMethod, g.user+":"+stored+":"+ch.Nonce)
	if err != nil {
		return "", err
	}

	var res struct {
		Sid string `json:"sid"`
	}
	if err := g.call(ctx, "login", map[string]any{"username": g.user, "hash": loginHash}, &res); err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	if res.Sid == "" {
		return "", fmt.Errorf("login: router returned no session id")
	}
	return res.Sid, nil
}

func (g *GLAuth) call(ctx context.Context, method string, params, out any) error {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.rpcURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(g.rpcURL, "http://") {
		return fmt.Errorf("HTTP %d from %s (the admin panel may force HTTPS; try RPC_URL=https://127.0.0.1/rpc)",
			resp.StatusCode, g.rpcURL)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, g.rpcURL)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&env); err != nil {
		return fmt.Errorf("invalid JSON from router: %w", err)
	}
	if env.Error != nil {
		return fmt.Errorf("router error %d: %s", env.Error.Code, env.Error.Message)
	}
	if len(env.Result) == 0 || string(env.Result) == "null" {
		return fmt.Errorf("router returned no result")
	}
	return json.Unmarshal(env.Result, out)
}

// challengeHash applies the digest the router asked for in "hash-method".
func challengeHash(method, s string) (string, error) {
	switch strings.ToLower(method) {
	case "", "md5":
		sum := md5.Sum([]byte(s))
		return hex.EncodeToString(sum[:]), nil
	case "sha256":
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("router asks for unsupported hash-method %q", method)
	}
}

// readShadowHash returns the crypt() hash stored for user in a shadow file.
func readShadowHash(path, user string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot read %s (the bridge must run as root on the router): %w", path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 2 || fields[0] != user {
			continue
		}
		h := fields[1]
		if h == "" || strings.HasPrefix(h, "!") || strings.HasPrefix(h, "*") || !strings.HasPrefix(h, "$") {
			return "", fmt.Errorf("user %s has no usable password hash in %s", user, path)
		}
		return h, nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("user %s not found in %s", user, path)
}

// newHTTPClient returns a client for target that never uses environment
// proxies and never follows redirects (a redirect from AdGuard means "not
// logged in"). For https on the router's own loopback address the self-signed
// certificate is accepted: loopback traffic never leaves the router.
func newHTTPClient(target string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
	if u, err := url.Parse(target); err == nil && u.Scheme == "https" && isLoopback(u.Hostname()) {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback only
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
