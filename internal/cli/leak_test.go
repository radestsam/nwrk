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
	return leak.DNSObservation{Resolvers: []leak.IPInfo{{IP: "198.51.100.7"}}}, nil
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
	if code != 1 || !strings.Contains(out, "Result: 1 problem.") || !strings.Contains(out, "is not the address you expected with --expect-egress") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestLeakExpectationIgnoresResolvers(t *testing.T) {
	// The egress address matches the expectation. A resolver in another
	// network must not give an error finding or exit 1.
	code, out, errs := runLeak(t, leakIP{}, "-o", "json", "--expect-egress", "country:IR")
	if code != 0 || strings.Contains(out, "DNS_RESOLVER_EXPECTATION_MISMATCH") {
		t.Fatalf("code %d: %s %s", code, out, errs)
	}
}

func TestLeakHumanOutput(t *testing.T) {
	leakSeams.webrtc = leakRTC{}
	t.Cleanup(func() { leakSeams.webrtc = nil })
	code, out, _ := runLeak(t, leakIP{}, "webrtc")
	if code != 1 {
		t.Fatalf("code %d: %s", code, out)
	}
	// The webrtc test does not run the DNS test, so only the headings that
	// ran must show.
	if strings.Contains(out, "DNS resolvers") {
		t.Errorf("DNS section shown without the DNS test: %s", out)
	}
	for _, want := range []string{"Result: 1 warning.", "Warning  Your browser shares your local network address through WebRTC: 192.168.1.5.", "This can be wrong when:", "What nw saw", "Your IPv4 address", "Your IPv6 address", "none (this computer has no IPv6 connection)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q: %s", want, out)
		}
	}
	// The answer line must come before the observations.
	if strings.Index(out, "Result: 1 warning.") > strings.Index(out, "What nw saw") {
		t.Errorf("findings are not first: %s", out)
	}
	// The rule code is for scripts, not for the normal output.
	if strings.Contains(out, "WEBRTC_LOCAL_ADDRESS_EXPOSED") {
		t.Errorf("rule code shown in normal output: %s", out)
	}
}

func TestLeakHumanOutputNoFinding(t *testing.T) {
	leakSeams.webrtc = leakRTC{}
	t.Cleanup(func() { leakSeams.webrtc = nil })
	code, out, _ := runLeak(t, leakIP{}, "ip")
	if code != 0 || !strings.HasPrefix(out, "nw security leak\n\nResult: no problem found.") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestLeakUnreachableExitsTwo(t *testing.T) {
	code, _, _ := runLeak(t, leakIP{err: leak.ErrUnreachable}, "ip")
	if code != 2 {
		t.Fatalf("code %d", code)
	}
}

type leakDNSNoResult struct{}

func (leakDNSNoResult) Name() string    { return "fakedns" }
func (leakDNSNoResult) Hosts() []string { return []string{"dns.example"} }
func (leakDNSNoResult) Observe(context.Context, leak.Lookuper) (leak.DNSObservation, error) {
	return leak.DNSObservation{}, nil
}

func TestLeakNoResultNote(t *testing.T) {
	leakSeams.ip = leakIP{}
	leakSeams.dns = map[string]leak.DNSProvider{"ipleak": leakDNSNoResult{}}
	leakSeams.lookup = leakLookup{}
	t.Cleanup(func() { leakSeams.ip, leakSeams.dns, leakSeams.lookup = nil, nil, nil })
	var out, errb bytes.Buffer
	code := Execute(context.Background(), []string{"security", "leak", "dns"}, &out, &errb)
	if code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Result: no problem found. 1 test gave no result.") || !strings.Contains(out.String(), "Note") {
		t.Fatalf("no result note missing: %s", out.String())
	}
}

func TestLeakUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"--expect-egress", "x"}, {"--dns-provider", "x"}} {
		if code, _, _ := runLeak(t, leakIP{}, args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

func TestLeakUnusedFlagsIgnored(t *testing.T) {
	code, out, errs := runLeak(t, leakIP{}, "ip", "--stun", "bogus", "--dns-provider", "x")
	if code != 0 {
		t.Fatalf("code %d: %s %s", code, out, errs)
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
	if code, out, _ := runLeak(t, leakIP{}, "webrtc"); code != 0 || !strings.Contains(out, "the browser did not answer in time") {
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
