package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/radestsam/nwrk/internal/leak"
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
	for _, args := range [][]string{{"webrtc"}, {"bogus"}, {"--expect-egress", "x"}, {"--dns-provider", "x"}} {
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
