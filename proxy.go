package main

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxRequestBody = 16 << 20 // 16 MiB, enough for large custom rule sets

// Headers that must not be forwarded in either direction.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Request headers the bridge never passes on to AdGuard Home: the app's own
// credentials stay with the bridge, and the router session is added by us.
var strippedRequestHeaders = []string{
	"Authorization", "Cookie", "Origin", "Referer",
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip",
}

// Proxy forwards already-authenticated /control/ requests to AdGuard Home,
// adding the GL.iNet session cookie.
type Proxy struct {
	upstream *url.URL
	tokens   TokenSource
	client   *http.Client
	log      *Logger
}

func NewProxy(upstream *url.URL, tokens TokenSource, log *Logger) *Proxy {
	return &Proxy{upstream: upstream, tokens: tokens, client: newHTTPClient(upstream.String(), 60*time.Second), log: log}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		if err != nil {
			httpError(w, http.StatusBadRequest, "could not read request body")
			return
		}
		if len(b) > maxRequestBody {
			httpError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		body = b
	}

	token := p.tokens.Token()
	if token == "" {
		t, err := p.tokens.Refresh(r.Context(), "")
		if err != nil {
			httpError(w, http.StatusBadGateway, "bridge could not log in to the router; check: logread -e gl-agh-bridge")
			return
		}
		token = t
	}

	resp, err := p.forward(r, body, token)
	if err != nil {
		p.log.Errorf("%s %s: upstream error: %v", r.Method, r.URL.Path, err)
		httpError(w, http.StatusBadGateway, "AdGuard Home is not reachable")
		return
	}
	if rejectedSession(resp) {
		drain(resp)
		p.log.Debugf("AdGuard Home rejected the router session (HTTP %d); logging in again", resp.StatusCode)
		t, err := p.tokens.Refresh(r.Context(), token)
		if err != nil {
			httpError(w, http.StatusBadGateway, "bridge could not log in to the router; check: logread -e gl-agh-bridge")
			return
		}
		resp, err = p.forward(r, body, t)
		if err != nil {
			p.log.Errorf("%s %s: upstream error: %v", r.Method, r.URL.Path, err)
			httpError(w, http.StatusBadGateway, "AdGuard Home is not reachable")
			return
		}
		if rejectedSession(resp) {
			drain(resp)
			p.log.Errorf("AdGuard Home still rejects the router session (HTTP %d); run: gl-agh-bridge selftest", resp.StatusCode)
			httpError(w, http.StatusBadGateway, "AdGuard Home did not accept the router session; run: gl-agh-bridge selftest")
			return
		}
	}
	defer resp.Body.Close()

	h := w.Header()
	for k, vv := range resp.Header {
		h[k] = append([]string(nil), vv...)
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
	h.Del("Set-Cookie") // AdGuard/GL cookies are none of the app's business
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		p.log.Debugf("%s %s: client went away: %v", r.Method, r.URL.Path, err)
	}
	p.log.Debugf("%s %s -> %d (%s)", r.Method, r.URL.Path, resp.StatusCode, time.Since(start).Round(time.Millisecond))
}

func (p *Proxy) forward(r *http.Request, body []byte, token string) (*http.Response, error) {
	u := *p.upstream
	u.Path = strings.TrimSuffix(p.upstream.Path, "/") + r.URL.Path
	u.RawPath = ""
	u.RawQuery = r.URL.RawQuery
	u.Fragment = ""

	var rd io.Reader = http.NoBody
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header = r.Header.Clone()
	for _, k := range hopHeaders {
		req.Header.Del(k)
	}
	for _, k := range strippedRequestHeaders {
		req.Header.Del(k)
	}
	req.AddCookie(&http.Cookie{Name: "Admin-Token", Value: token})
	req.ContentLength = int64(len(body))
	return p.client.Do(req)
}

// rejectedSession reports whether AdGuard Home refused the router session.
// In GL.iNet mode it answers with 401/403, or redirects to the GL login page.
func rejectedSession(resp *http.Response) bool {
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return true
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return true
	}
	return false
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg+"\n")
}
