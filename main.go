// gl-agh-bridge lets standard AdGuard Home apps (such as "AdGuard Home Remote"
// on iOS) talk to the AdGuard Home that is built into GL.iNet routers, without
// changing AdGuard Home's GL.iNet integration.
//
// It runs on the router itself, checks the app's own username and password,
// logs in to the router with the hash from /etc/shadow, and forwards only the
// AdGuard Home API (/control/...) with the GL.iNet "Admin-Token" cookie.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

const defaultConfigPath = "/etc/gl-agh-bridge.conf"

func main() {
	fs := flag.NewFlagSet("gl-agh-bridge", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfigPath, "path to the config file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `gl-agh-bridge %s

Usage: gl-agh-bridge [-c config] <command>

Commands:
  run        start the bridge (default)
  selftest   log in to the router and check that AdGuard Home accepts the session
  genpass    print a random password for BRIDGE_PASSWORD
  version    print the version
`, version)
	}
	_ = fs.Parse(os.Args[1:])
	cmd := "run"
	if fs.NArg() > 0 {
		cmd = fs.Arg(0)
	}

	switch cmd {
	case "run":
		os.Exit(run(*cfgPath))
	case "selftest":
		os.Exit(selftest(*cfgPath))
	case "genpass":
		fmt.Println(genpass())
	case "version":
		fmt.Println(version)
	default:
		fs.Usage()
		os.Exit(2)
	}
}

func loadOrDie(path string, logger *Logger) *Config {
	cfg, warnings, err := LoadConfig(path)
	if err != nil {
		logger.Errorf("config: %v", err)
		os.Exit(1)
	}
	for _, w := range warnings {
		logger.Infof("warning: %s", w)
	}
	return cfg
}

func run(cfgPath string) int {
	logger := NewLogger("info")
	cfg := loadOrDie(cfgPath, logger)
	logger = NewLogger(cfg.LogLevel)

	upstream, _ := url.Parse(cfg.AdGuardURL) // validated in LoadConfig
	gl := NewGLAuth(cfg, logger)
	handler := NewGate(cfg, NewProxy(upstream, gl, logger), logger)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		_, _ = gl.Refresh(lctx, "") // errors are logged; requests retry later
	}()

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	logger.Infof("gl-agh-bridge %s listening on %s, forwarding /control/ to %s", version, cfg.Listen, cfg.AdGuardURL)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Errorf("server: %v", err)
			return 1
		}
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		logger.Infof("stopped")
	}
	return 0
}

// selftest logs in to the router and probes AdGuard Home with and without
// the session, so you can see which ADGUARD_URL works on your firmware.
func selftest(cfgPath string) int {
	logger := NewLogger("info")
	cfg := loadOrDie(cfgPath, logger)
	quiet := NewLogger("silent")
	fmt.Printf("config            OK (%s)\n", cfgPath)

	if _, err := readShadowHash(cfg.ShadowFile, cfg.RouterUser); err != nil {
		fmt.Printf("password hash     FAIL: %v\n", err)
		return 1
	}
	fmt.Printf("password hash     OK (%s, user %s)\n", cfg.ShadowFile, cfg.RouterUser)

	gl := NewGLAuth(cfg, quiet)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sid, err := gl.Refresh(ctx, "")
	if err != nil {
		fmt.Printf("router login      FAIL: %v\n", err)
		return 1
	}
	fmt.Printf("router login      OK (%s)\n", cfg.RPCURL)

	candidates := []string{cfg.AdGuardURL}
	for _, c := range []string{"http://127.0.0.1:3000", "http://127.0.0.1"} {
		if c != cfg.AdGuardURL {
			candidates = append(candidates, c)
		}
	}
	configuredOK := false
	var working []string
	for i, base := range candidates {
		client := newHTTPClient(base, 10*time.Second)
		withCode, version := probeStatus(ctx, client, base, sid)
		withoutCode, _ := probeStatus(ctx, client, base, "")
		label := "alternative"
		if i == 0 {
			label = "configured "
		}
		ok := withCode == http.StatusOK && version != ""
		state := "does not work"
		if ok {
			state = "WORKS (AdGuard Home " + version + ")"
			working = append(working, base)
			if i == 0 {
				configuredOK = true
			}
		}
		fmt.Printf("%s       %-24s with session: %s, without: %s -> %s\n",
			label, base, codeText(withCode), codeText(withoutCode), state)
		if ok && withoutCode == http.StatusOK {
			fmt.Printf("                  note: %s answers without any login, so AdGuard is not in GL.iNet mode there\n", base)
		}
	}

	switch {
	case configuredOK:
		fmt.Println("\nResult: OK. Point the app at this router, port", portOf(cfg.Listen), "with BRIDGE_USER / BRIDGE_PASSWORD.")
		return 0
	case len(working) > 0:
		fmt.Printf("\nResult: set ADGUARD_URL=%s in %s and restart: /etc/init.d/gl-agh-bridge restart\n", working[0], cfgPath)
		return 1
	default:
		fmt.Println("\nResult: AdGuard Home did not accept the router session on any address.")
		fmt.Println("Is AdGuard Home switched on in the GL.iNet admin panel (Applications > AdGuard Home)?")
		return 1
	}
}

func probeStatus(ctx context.Context, client *http.Client, base, sid string) (int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/control/status", nil)
	if err != nil {
		return 0, ""
	}
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: "Admin-Token", Value: sid})
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	var st struct {
		Version string `json:"version"`
	}
	if resp.StatusCode == http.StatusOK {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
	}
	return resp.StatusCode, st.Version
}

func codeText(code int) string {
	if code == 0 {
		return "no answer"
	}
	return fmt.Sprintf("HTTP %d", code)
}

func portOf(listen string) string {
	for i := len(listen) - 1; i >= 0; i-- {
		if listen[i] == ':' {
			return listen[i+1:]
		}
	}
	return listen
}

func genpass() string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Logger is a tiny levelled logger that writes to stderr (procd sends it to logread).
type Logger struct {
	debug, silent bool
	l             *log.Logger
}

func NewLogger(level string) *Logger {
	return &Logger{debug: level == "debug", silent: level == "silent", l: log.New(os.Stderr, "", 0)}
}

func (l *Logger) Infof(format string, args ...any) {
	if !l.silent {
		l.l.Printf(format, args...)
	}
}

func (l *Logger) Errorf(format string, args ...any) {
	if !l.silent {
		l.l.Printf("error: "+format, args...)
	}
}

func (l *Logger) Debugf(format string, args ...any) {
	if l.debug && !l.silent {
		l.l.Printf("debug: "+format, args...)
	}
}
