package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie  = "agh_session"
	maxFailures    = 10               // wrong logins per IP ...
	failureWindow  = 15 * time.Minute // ... within this window ...
	lockoutPeriod  = 15 * time.Minute // ... lock that IP out for this long
	maxSessions    = 256
	maxTrackedIPs  = 4096
	maxLoginBodyKB = 4
)

type failState struct {
	count        int
	first        time.Time
	blockedUntil time.Time
}

// Gate authenticates the app before anything reaches AdGuard Home.
// It accepts HTTP Basic auth (what most AdGuard Home apps use) and the
// cookie-based /control/login flow of the AdGuard Home web API.
type Gate struct {
	userSum [32]byte
	passSum [32]byte
	ttl     time.Duration
	next    http.Handler
	log     *Logger
	now     func() time.Time

	mu       sync.Mutex
	sessions map[string]time.Time // token -> expiry
	fails    map[string]*failState
}

func NewGate(cfg *Config, next http.Handler, log *Logger) *Gate {
	return &Gate{
		userSum:  sha256.Sum256([]byte(cfg.BridgeUser)),
		passSum:  sha256.Sum256([]byte(cfg.BridgePassword)),
		ttl:      cfg.SessionTTL,
		next:     next,
		log:      log,
		now:      time.Now,
		sessions: map[string]time.Time{},
		fails:    map[string]*failState{},
	}
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if !strings.HasPrefix(p, "/control/") || path.Clean(p) != p {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	ip := clientIP(r)

	switch p {
	case "/control/login":
		g.handleLogin(w, r, ip)
		return
	case "/control/logout":
		g.handleLogout(w, r)
		return
	}

	if g.blocked(ip) {
		httpError(w, http.StatusTooManyRequests, "too many failed logins, try again later")
		return
	}
	if g.validSession(r) {
		g.next.ServeHTTP(w, r)
		return
	}
	if user, pass, ok := r.BasicAuth(); ok {
		if g.checkCredentials(user, pass) {
			g.clearFailures(ip)
			g.next.ServeHTTP(w, r)
			return
		}
		g.recordFailure(ip)
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="AdGuard Home", charset="UTF-8"`)
	httpError(w, http.StatusUnauthorized, "unauthorized")
}

func (g *Gate) handleLogin(w http.ResponseWriter, r *http.Request, ip string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if g.blocked(ip) {
		httpError(w, http.StatusTooManyRequests, "too many failed logins, try again later")
		return
	}
	var creds struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxLoginBodyKB<<10)).Decode(&creds); err != nil {
		httpError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !g.checkCredentials(creds.Name, creds.Password) {
		g.recordFailure(ip)
		httpError(w, http.StatusForbidden, "invalid username or password")
		return
	}
	g.clearFailures(ip)

	token, err := randomToken()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "internal error")
		return
	}
	g.mu.Lock()
	g.pruneSessionsLocked()
	g.sessions[tokenKey(token)] = g.now().Add(g.ttl)
	g.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(g.ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "OK\n")
	g.log.Infof("app logged in from %s", ip)
}

func (g *Gate) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		g.mu.Lock()
		delete(g.sessions, tokenKey(c.Value))
		g.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "OK\n")
}

func (g *Gate) validSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	key := tokenKey(c.Value)
	g.mu.Lock()
	defer g.mu.Unlock()
	exp, ok := g.sessions[key]
	if !ok {
		return false
	}
	if g.now().After(exp) {
		delete(g.sessions, key)
		return false
	}
	return true
}

// checkCredentials compares in constant time (hashing first equalises lengths).
func (g *Gate) checkCredentials(user, pass string) bool {
	u := sha256.Sum256([]byte(user))
	p := sha256.Sum256([]byte(pass))
	okUser := subtle.ConstantTimeCompare(u[:], g.userSum[:])
	okPass := subtle.ConstantTimeCompare(p[:], g.passSum[:])
	return okUser&okPass == 1
}

func (g *Gate) blocked(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	f, ok := g.fails[ip]
	return ok && g.now().Before(f.blockedUntil)
}

func (g *Gate) recordFailure(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if len(g.fails) >= maxTrackedIPs {
		for k, f := range g.fails {
			if now.After(f.blockedUntil) && now.Sub(f.first) > failureWindow {
				delete(g.fails, k)
			}
		}
	}
	f, ok := g.fails[ip]
	if !ok || now.Sub(f.first) > failureWindow {
		f = &failState{first: now}
		g.fails[ip] = f
	}
	f.count++
	if f.count >= maxFailures {
		f.blockedUntil = now.Add(lockoutPeriod)
		f.count = 0
		f.first = now
		g.log.Infof("blocked %s for %s after %d failed logins", ip, lockoutPeriod, maxFailures)
	} else {
		g.log.Infof("failed login from %s", ip)
	}
}

func (g *Gate) clearFailures(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if f, ok := g.fails[ip]; ok && !g.now().Before(f.blockedUntil) {
		delete(g.fails, ip)
	}
}

func (g *Gate) pruneSessionsLocked() {
	now := g.now()
	for k, exp := range g.sessions {
		if now.After(exp) {
			delete(g.sessions, k)
		}
	}
	for len(g.sessions) >= maxSessions { // drop the session that expires first
		var oldest string
		var oldestExp time.Time
		for k, exp := range g.sessions {
			if oldest == "" || exp.Before(oldestExp) {
				oldest, oldestExp = k, exp
			}
		}
		delete(g.sessions, oldest)
	}
}

// Sessions are stored by hash so a memory dump does not reveal usable tokens.
func tokenKey(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// clientIP uses the TCP peer address only; forwarded-for headers are ignored
// on purpose so they cannot be used to dodge the lockout.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
