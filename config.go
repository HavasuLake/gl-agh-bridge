package main

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the bridge settings. It is read from a simple KEY=value file.
type Config struct {
	Listen         string        // address the bridge listens on, e.g. 0.0.0.0:3001
	BridgeUser     string        // username the app uses to log in to the bridge
	BridgePassword string        // password the app uses to log in to the bridge
	RouterUser     string        // GL.iNet admin user (root)
	RPCURL         string        // GL.iNet JSON-RPC endpoint
	AdGuardURL     string        // where AdGuard Home's API is reachable on the router
	ShadowFile     string        // where the router's password hashes live
	LogLevel       string        // info or debug
	SessionTTL     time.Duration // lifetime of app sessions created via /control/login
}

func defaultConfig() Config {
	return Config{
		Listen:     "0.0.0.0:3001",
		BridgeUser: "admin",
		RouterUser: "root",
		RPCURL:     "http://127.0.0.1/rpc",
		AdGuardURL: "http://127.0.0.1:3000",
		ShadowFile: "/etc/shadow",
		LogLevel:   "info",
		SessionTTL: 30 * 24 * time.Hour,
	}
}

const minPasswordLen = 12

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (*Config, []string, error) {
	c := defaultConfig()
	var warnings []string

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	if st, err := f.Stat(); err == nil && st.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, fmt.Sprintf(
			"%s is readable by other users (mode %o); run: chmod 600 %s", path, st.Mode().Perm(), path))
	}

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, nil, fmt.Errorf("%s:%d: expected KEY=value", path, lineNo)
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		val = unquote(strings.TrimSpace(val))
		switch key {
		case "LISTEN":
			c.Listen = val
		case "BRIDGE_USER":
			c.BridgeUser = val
		case "BRIDGE_PASSWORD":
			c.BridgePassword = val
		case "ROUTER_USER":
			c.RouterUser = val
		case "RPC_URL":
			c.RPCURL = val
		case "ADGUARD_URL":
			c.AdGuardURL = val
		case "SHADOW_FILE":
			c.ShadowFile = val
		case "LOG_LEVEL":
			c.LogLevel = strings.ToLower(val)
		case "SESSION_TTL_HOURS":
			h, err := strconv.Atoi(val)
			if err != nil || h < 1 {
				return nil, nil, fmt.Errorf("%s:%d: SESSION_TTL_HOURS must be a positive number", path, lineNo)
			}
			c.SessionTTL = time.Duration(h) * time.Hour
		default:
			return nil, nil, fmt.Errorf("%s:%d: unknown setting %q", path, lineNo, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if err := c.validate(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, warnings, nil
}

func (c *Config) validate() error {
	if c.Listen == "" {
		return fmt.Errorf("LISTEN is empty")
	}
	if c.BridgeUser == "" {
		return fmt.Errorf("BRIDGE_USER is empty")
	}
	if len(c.BridgePassword) < minPasswordLen {
		return fmt.Errorf("BRIDGE_PASSWORD must be at least %d characters", minPasswordLen)
	}
	if c.RouterUser == "" {
		return fmt.Errorf("ROUTER_USER is empty")
	}
	for name, raw := range map[string]string{"RPC_URL": c.RPCURL, "ADGUARD_URL": c.AdGuardURL} {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s must be an http(s) URL, got %q", name, raw)
		}
	}
	if c.LogLevel != "info" && c.LogLevel != "debug" {
		return fmt.Errorf("LOG_LEVEL must be info or debug")
	}
	return nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}
