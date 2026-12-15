package reporting

import (
	"bytes"
	"strings"
	"testing"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
	"github.com/radestsam/nwrk/internal/output"
)

func TestLeakResultColor(t *testing.T) {
	cases := []struct {
		name string
		sev  domain.Severity
		want string
	}{
		{"warning", domain.SeverityWarning, "\x1b[33mResult: 1 warning.\x1b[0m"},
		{"problem", domain.SeverityError, "\x1b[31mResult: 1 problem.\x1b[0m"},
	}
	for _, c := range cases {
		var b strings.Builder
		rep := &leak.Report{Findings: []domain.Finding{{Severity: c.sev, Summary: "s"}}}
		Leak(&output.Renderer{Out: &b, Color: true}, rep, false)
		if !strings.Contains(b.String(), c.want) {
			t.Errorf("%s: got %q", c.name, b.String())
		}
	}
}

func TestLeakBrowserLineHasNoRepeatedEntries(t *testing.T) {
	var b strings.Builder
	rep := &leak.Report{WebRTC: &leak.WebRTC{
		Status: leak.WebRTCCompleted,
		STUN:   "stun.example:3478",
		Candidates: []webrtc.Candidate{
			{Type: "host", IP: "a.local", MDNS: true},
			{Type: "host", IP: "b.local", MDNS: true},
			{Type: "host", IP: "c.local", MDNS: true},
			{Type: "srflx", IP: "203.0.113.9", Family: "ipv4"},
			{Type: "srflx", IP: "203.0.113.9", Family: "ipv4"},
		},
	}}
	Leak(&output.Renderer{Out: &b}, rep, false)
	out := b.String()
	if n := strings.Count(out, "local address hidden by the browser"); n != 1 {
		t.Errorf("hidden address shown %d times: %s", n, out)
	}
	if n := strings.Count(out, "public address 203.0.113.9"); n != 1 {
		t.Errorf("public address shown %d times: %s", n, out)
	}
}

func TestLeakHeadlineWhenTestCouldNotRun(t *testing.T) {
	var buf bytes.Buffer
	r := &output.Renderer{Out: &buf, Format: output.Human}
	rep := &leak.Report{Egress: []leak.Egress{{Family: leak.IPv4, Status: leak.StatusUnreachable, Error: "x"}}}
	Leak(r, rep, false)
	if !strings.Contains(buf.String(), "Result: 1 check could not run.") || strings.Contains(buf.String(), "no problem found") {
		t.Fatalf("%s", buf.String())
	}
}
