// Package webrtc runs the browser side of the WebRTC leak test.
//
// nw serves one small page on 127.0.0.1 and opens it in the browser. The
// page gathers ICE candidates and posts them back once. The page loads
// nothing from the internet, and the server stops after the first valid
// result or after the wait time.
package webrtc

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

//go:embed page.html
var pageHTML string

//go:embed app.js
var appJS []byte

// csp is the content security policy of the page.
const csp = "default-src 'none'; script-src 'self'; connect-src 'self'"

// DefaultWait is how long nw waits for the browser.
const DefaultWait = 30 * time.Second

// ErrNotCompleted means the browser did not send a result in time.
var ErrNotCompleted = errors.New("the browser did not answer in time")

// Candidate is one ICE candidate.
type Candidate struct {
	Type   string `json:"type"` // host, srflx, prflx or relay
	IP     string `json:"ip"`
	Family string `json:"family,omitempty"` // ipv4 or ipv6; empty for mDNS names
	MDNS   bool   `json:"mdns"`
}

// Result is what the browser reported.
type Result struct {
	UserAgent  string      `json:"user_agent"`
	Candidates []Candidate `json:"candidates"`
}

// ParseCandidate reads an ICE candidate line such as
// "candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host".
func ParseCandidate(line string) (Candidate, bool) {
	f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "a="))
	if len(f) < 8 || !strings.HasPrefix(f[0], "candidate:") {
		return Candidate{}, false
	}
	c := Candidate{IP: f[4]}
	for i := 6; i+1 < len(f); i++ {
		if f[i] == "typ" {
			c.Type = f[i+1]
			break
		}
	}
	if c.Type == "" {
		return Candidate{}, false
	}
	if strings.HasSuffix(strings.ToLower(c.IP), ".local") {
		c.MDNS = true
		return c, true
	}
	a, err := netip.ParseAddr(c.IP)
	if err != nil {
		return Candidate{}, false
	}
	c.IP = a.String()
	c.Family = "ipv4"
	if a.Is6() && !a.Is4In6() {
		c.Family = "ipv6"
	}
	return c, true
}

// Collector runs the test.
type Collector struct {
	// STUN is the host:port of the STUN server that the browser uses.
	STUN string
	// Wait is the longest wait for the browser. Default: DefaultWait.
	Wait time.Duration
	// NoOpen prints the URL and does not open the browser.
	NoOpen bool
	// Open starts the browser. Default: the system opener.
	Open func(url string) error
	// ShowURL receives the page URL when the user must open it by hand.
	ShowURL func(url string)
}

// Run serves the page and waits for one result.
func (c Collector) Run(ctx context.Context) (Result, error) {
	wait := c.Wait
	if wait <= 0 {
		wait = DefaultWait
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Result{}, err
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return Result{}, err
	}
	token := hex.EncodeToString(tok[:])
	host := ln.Addr().String()
	got := make(chan Result, 1)
	srv := &http.Server{Handler: handler(token, host, c.STUN, got), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	url := "http://" + host + "/" + token + "/"
	if c.NoOpen {
		c.show(url)
	} else {
		open := c.Open
		if open == nil {
			open = OpenBrowser
		}
		if err := open(url); err != nil {
			c.show(url)
		}
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case r := <-got:
		return r, nil
	case <-timer.C:
		return Result{}, ErrNotCompleted
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

func (c Collector) show(url string) {
	if c.ShowURL != nil {
		c.ShowURL(url)
	}
}

func handler(token, host, stun string, got chan<- Result) http.Handler {
	page := template.Must(template.New("page").Parse(pageHTML))
	prefix := "/" + token + "/"
	used := make(chan struct{}, 1)
	used <- struct{}{}
	mux := http.NewServeMux()
	mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		switch {
		case r.URL.Path == prefix && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = page.Execute(w, struct{ STUN string }{stun})
		case r.URL.Path == prefix+"app.js" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write(appJS)
		case r.URL.Path == prefix+"result" && r.Method == http.MethodPost:
			select {
			case <-used:
			default:
				http.Error(w, "already received", http.StatusConflict)
				return
			}
			var in struct {
				UserAgent  string   `json:"user_agent"`
				Candidates []string `json:"candidates"`
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			if err == nil {
				err = json.Unmarshal(b, &in)
			}
			if err != nil {
				used <- struct{}{}
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			res := Result{UserAgent: in.UserAgent, Candidates: []Candidate{}}
			for _, line := range in.Candidates {
				if c, ok := ParseCandidate(line); ok {
					res.Candidates = append(res.Candidates, c)
				}
			}
			got <- res
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
	// A request with another Host header can come from DNS rebinding.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// openCommand returns the command that opens url in the default browser.
func openCommand(goos, url string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{url}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", url}
	}
	return "xdg-open", []string{url}
}

// OpenBrowser opens url in the default browser.
func OpenBrowser(url string) error {
	name, args := openCommand(goosName, url)
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
