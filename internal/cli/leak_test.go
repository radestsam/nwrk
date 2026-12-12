package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/radestsam/nwrk/internal/leak"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
	"github.com/radestsam/nwrk/schema"
)

type leakIP struct{ err error }

func (leakIP) Name() string    { return "fake" }
func (leakIP) Hosts() []string { return []string{"ip.example"} }
func (p leakIP) Lookup(_ context.Context, f leak.Family) (leak.IPInfo, error) {
	if p.err != nil {
		return leak.IPInfo{}, p.err
	}
	if f == leak.IPv6 {
		return leak.IPInfo{}, leak.ErrNotRoutable
	}
	return leak.IPInfo{IP: "203.0.113.9", ASN: "AS64500", Country: "IR"}, nil
}
func (leakIP) Describe(context.Context, string) (leak.IPInfo, error) { return leak.IPInfo{}, nil }

type leakDNS struct{}

func (leakDNS) Name() string    { return "fakedns" }
func (leakDNS) Hosts() []string { return []string{"dns.example"} }
func (leakDNS) Observe(context.Context, leak.Lookuper) (leak.DNSObservation, error) {
	return leak.DNSObservation{}, nil
}

type leakLookup struct{}

func (leakLookup) LookupIP(context.Context, string, string) ([]net.IP, error) { return nil, nil }

func runLeak(t *testing.T, ip leakIP, args ...string) (int, string, string) {
	t.Helper()
	leakSeams.ip = ip
	leakSeams.dns = map[string]leak.DNSProvider{"ipleak": leakDNS{}}
	leakSeams.lookup = leakLookup{}
	t.Cleanup(func() { leakSeams.ip, leakSeams.dns, leakSeams.lookup = nil, nil, nil })
	var out, errb bytes.Buffer
	code := Execute(context.Background(), append([]string{"security", "leak"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestLeakJSONMatchesSchema(t *testing.T) {
	code, out, errs := runLeak(t, leakIP{}, "-o", "json")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errs)
	}
	if err := schema.ValidateLeak([]byte(out)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(errs, "ip.example") || !strings.Contains(errs, "dns.example") {
		t.Errorf("hosts not disclosed: %q", errs)
	}
}

func TestLeakExpectationExitsOne(t *testing.T) {
	code, out, _ := runLeak(t, leakIP{}, "ip", "--expect-egress", "country:DE")
	if code != 1 || !strings.Contains(out, "EGRESS_EXPECTATION_MISMATCH") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestLeakUnreachableExitsTwo(t *testing.T) {
	code, _, _ := runLeak(t, leakIP{err: leak.ErrUnreachable}, "ip")
	if code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestLeakUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"--expect-egress", "x"}, {"--dns-provider", "x"}} {
		if code, _, _ := runLeak(t, leakIP{}, args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

func TestLeakDryRunContactsNothing(t *testing.T) {
	code, out, errs := runLeak(t, leakIP{err: leak.ErrUnreachable}, "--dry-run", "-o", "json")
	if code != 0 || errs != "" {
		t.Fatalf("code %d %q", code, errs)
	}
	var doc struct {
		DryRun    bool `json:"dry_run"`
		Providers []struct{ Host string }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || !doc.DryRun || len(doc.Providers) != 3 {
		t.Fatalf("%v %s", err, out)
	}
}

type leakRTC struct{ err error }

func (leakRTC) STUN() string { return "stun.example:3478" }
func (r leakRTC) Run(context.Context) (webrtc.Result, error) {
	if r.err != nil {
		return webrtc.Result{}, r.err
	}
	return webrtc.Result{UserAgent: "UA", Candidates: []webrtc.Candidate{
		{Type: "host", IP: "192.168.1.5", Family: "ipv4"},
		{Type: "srflx", IP: "203.0.113.9", Family: "ipv4"},
	}}, nil
}

func TestLeakWebRTC(t *testing.T) {
	leakSeams.webrtc = leakRTC{}
	t.Cleanup(func() { leakSeams.webrtc = nil })
	code, out, _ := runLeak(t, leakIP{}, "webrtc", "-o", "json")
	if code != 1 {
		t.Fatalf("code %d: %s", code, out)
	}
	if err := schema.ValidateLeak([]byte(out)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "WEBRTC_LOCAL_ADDRESS_EXPOSED") {
		t.Errorf("no local address finding: %s", out)
	}
	leakSeams.webrtc = leakRTC{err: webrtc.ErrNotCompleted}
	if code, out, _ := runLeak(t, leakIP{}, "webrtc"); code != 0 || !strings.Contains(out, "WEBRTC_NOT_COMPLETED") {
		t.Fatalf("code %d: %s", code, out)
	}
	if code, _, _ := runLeak(t, leakIP{}, "webrtc", "--stun", "bogus"); code != 2 {
		t.Errorf("bad --stun: code %d", code)
	}
}

func TestLeakDefaultSkipsWebRTC(t *testing.T) {
	leakSeams.webrtc = leakRTC{err: errors.New("must not run")}
	t.Cleanup(func() { leakSeams.webrtc = nil })
	if code, out, _ := runLeak(t, leakIP{}, "-o", "json"); code != 0 || strings.Contains(out, `"webrtc"`) {
		t.Fatalf("code %d: %s", code, out)
	}
}
