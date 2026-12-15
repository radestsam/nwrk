package webrtc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseCandidate(t *testing.T) {
	cases := []struct {
		line string
		want Candidate
		ok   bool
	}{
		{"candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host generation 0", Candidate{Type: "host", IP: "192.168.1.5", Family: "ipv4"}, true},
		{"candidate:2 1 udp 1686052607 203.0.113.9 54321 typ srflx raddr 192.168.1.5 rport 54321", Candidate{Type: "srflx", IP: "203.0.113.9", Family: "ipv4"}, true},
		{"candidate:3 1 udp 2122262783 2001:db8:0:0::5 5000 typ host", Candidate{Type: "host", IP: "2001:db8::5", Family: "ipv6"}, true},
		{"candidate:4 1 udp 2113937151 a1b2c3d4-0000.local 5000 typ host", Candidate{Type: "host", IP: "a1b2c3d4-0000.local", MDNS: true}, true},
		{"candidate:5 1 udp 1 not-an-ip 5000 typ host", Candidate{}, false},
		{"junk", Candidate{}, false},
	}
	for _, c := range cases {
		got, ok := ParseCandidate(c.line)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: got %+v %v", c.line, got, ok)
		}
	}
}

func TestOpenCommand(t *testing.T) {
	for goos, want := range map[string]string{"darwin": "open", "linux": "xdg-open", "windows": "rundll32"} {
		if name, _ := openCommand(goos, "u"); name != want {
			t.Errorf("%s: %s", goos, name)
		}
	}
}

// start runs a collector with a fake browser that calls do with the page URL.
func start(t *testing.T, wait time.Duration, do func(url string)) (Result, error) {
	t.Helper()
	c := Collector{STUN: "stun.example:3478", Wait: wait, Open: func(url string) error {
		go do(url)
		return nil
	}}
	return c.Run(context.Background())
}

func post(url, body string) (*http.Response, error) {
	return http.Post(url+"result", "application/json", strings.NewReader(body))
}

func TestCollectsOneResult(t *testing.T) {
	res, err := start(t, 5*time.Second, func(url string) {
		// The page carries the CSP and the STUN server.
		r, err := http.Get(url)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.Header.Get("Content-Security-Policy") == "" || !strings.Contains(string(b), "stun.example:3478") {
			return
		}
		body := `{"user_agent":"UA","candidates":["candidate:1 1 udp 1 192.168.1.5 5 typ host","candidate:2 1 udp 1 203.0.113.9 5 typ srflx raddr 0.0.0.0 rport 0"]}`
		if r, err := post(url, body); err == nil {
			r.Body.Close()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.UserAgent != "UA" || len(res.Candidates) != 2 || res.Candidates[1].Type != "srflx" {
		t.Fatalf("%+v", res)
	}
}

func TestHandlerAcceptsOneResult(t *testing.T) {
	const host = "127.0.0.1:43210"
	const token = "tok"
	got := make(chan Result, 1)
	srv := httptest.NewServer(handler(token, host, "stun.example:3478", got))
	defer srv.Close()
	send := func() int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/"+token+"/result", strings.NewReader(`{"user_agent":"UA","candidates":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusNoContent {
		t.Fatalf("first result: status %d", code)
	}
	if code := send(); code != http.StatusConflict {
		t.Fatalf("second result: status %d", code)
	}
	if r := <-got; r.UserAgent != "UA" {
		t.Fatalf("result %+v", r)
	}
}

func TestWrongTokenAndHost(t *testing.T) {
	done := make(chan [2]int, 1)
	_, err := start(t, 500*time.Millisecond, func(url string) {
		var codes [2]int
		if r, err := http.Get(strings.TrimSuffix(url, "/") + "x/"); err == nil {
			codes[0] = r.StatusCode
			r.Body.Close()
		}
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = "evil.example"
		if r, err := http.DefaultClient.Do(req); err == nil {
			codes[1] = r.StatusCode
			r.Body.Close()
		}
		done <- codes
	})
	if !errors.Is(err, ErrNotCompleted) {
		t.Fatalf("got %v", err)
	}
	codes := <-done
	if codes[0] != http.StatusNotFound || codes[1] != http.StatusForbidden {
		t.Fatalf("codes %v", codes)
	}
}

func TestBadBodyDoesNotConsumeTheSlot(t *testing.T) {
	res, err := start(t, 5*time.Second, func(url string) {
		if r, err := post(url, "not json"); err == nil {
			r.Body.Close()
		}
		if r, err := post(url, `{"user_agent":"UA","candidates":[]}`); err == nil {
			r.Body.Close()
		}
	})
	if err != nil || res.UserAgent != "UA" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestNoOpenShowsURL(t *testing.T) {
	var shown string
	c := Collector{Wait: 100 * time.Millisecond, NoOpen: true, ShowURL: func(u string) { shown = u }}
	if _, err := c.Run(context.Background()); !errors.Is(err, ErrNotCompleted) {
		t.Fatal(err)
	}
	if !strings.HasPrefix(shown, "http://127.0.0.1:") {
		t.Fatalf("url %q", shown)
	}
}

func TestOpenFailureShowsURL(t *testing.T) {
	var shown string
	c := Collector{Wait: 100 * time.Millisecond, Open: func(string) error { return errors.New("no browser") }, ShowURL: func(u string) { shown = u }}
	_, _ = c.Run(context.Background())
	if shown == "" {
		t.Fatal("URL not shown when the browser cannot open")
	}
}
