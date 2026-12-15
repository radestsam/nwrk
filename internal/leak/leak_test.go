package leak

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fakeLookup struct{ names []string }

func (f *fakeLookup) LookupIP(_ context.Context, network, host string) ([]net.IP, error) {
	f.names = append(f.names, network+" "+host)
	if network == "ip6" {
		return []net.IP{net.ParseIP("2001:db8::1")}, nil
	}
	return []net.IP{net.ParseIP("192.0.2.1")}, nil
}

func TestIfconfigLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json" || r.Header.Get("Accept") != "application/json" {
			http.Error(w, "bad", 400)
			return
		}
		_, _ = w.Write(fixture(t, "ifconfig.json"))
	}))
	defer srv.Close()
	p := &Ifconfig{BaseURL: srv.URL, Client: srv.Client()}
	got, err := p.Lookup(context.Background(), IPv4)
	if err != nil {
		t.Fatal(err)
	}
	want := IPInfo{IP: "203.0.113.9", ASN: "AS64500", Org: "Example Transit", Country: "DE"}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestIfconfigErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	p := &Ifconfig{BaseURL: srv.URL, Client: srv.Client()}
	if _, err := p.Lookup(context.Background(), IPv4); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
	// A closed port is an unreachable provider, not a missing route.
	p = &Ifconfig{BaseURL: "http://127.0.0.1:1", Timeout: time.Second}
	if _, err := p.Lookup(context.Background(), IPv4); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
	// A provider name that does not resolve is unreachable, not a missing
	// route. A filtered or broken name lookup must not look like "ok" to
	// the rest of the command.
	p = &Ifconfig{BaseURL: "http://ifconfig.invalid", Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "ifconfig.invalid", IsNotFound: true}
	})}}
	if _, err := p.Lookup(context.Background(), IPv4); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("name lookup failure: got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotRoutable(t *testing.T) {
	for _, s := range []string{"dial tcp6 [2001:db8::1]:443: connect: network is unreachable", "connect: no route to host"} {
		if !notRoutable(errors.New(s)) {
			t.Errorf("%q should be not routable", s)
		}
	}
	if notRoutable(errors.New("connection refused")) {
		t.Error("refused is not a missing route")
	}
	// A failed name lookup is not a missing route. The provider name may be
	// filtered or its DNS may not answer.
	if notRoutable(&net.DNSError{Err: "no such host", Name: "ifconfig.co", IsNotFound: true}) {
		t.Error("a name that does not resolve is not a missing route")
	}
	if notRoutable(&net.DNSError{Err: "i/o timeout", Name: "ifconfig.co", IsTimeout: true}) {
		t.Error("a lookup timeout is not a missing route")
	}
	if notRoutable(&net.DNSError{Err: "dial udp 198.51.100.7:53: connect: network is unreachable", Name: "ifconfig.co"}) {
		t.Error("a DNS error is not a missing route")
	}
}

func TestIpleakObserve(t *testing.T) {
	for name, want := range map[string]int{"ipleak.json": 2, "ipleak_empty.json": 0} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(fixture(t, name))
		}))
		l := &fakeLookup{}
		p := &Ipleak{URLFor: func(string) string { return srv.URL }, Client: srv.Client()}
		obs, err := p.Observe(context.Background(), l)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(obs.Resolvers) != want {
			t.Errorf("%s: %d resolvers", name, len(obs.Resolvers))
		}
		// A and AAAA are separate lookups.
		if len(l.names) != 2 || !strings.HasPrefix(l.names[0], "ip4 ") || !strings.HasPrefix(l.names[1], "ip6 ") {
			t.Errorf("lookups: %v", l.names)
		}
	}
}

func TestParseResolversSkipsEmptyIP(t *testing.T) {
	for _, raw := range []string{`["", "198.51.100.7"]`, `[{"ip":""},{"ip":"198.51.100.7"}]`} {
		got := parseResolvers(json.RawMessage(raw))
		if len(got) != 1 || got[0].IP != "198.51.100.7" {
			t.Errorf("%s: %+v", raw, got)
		}
	}
}

func TestBashwsObserve(t *testing.T) {
	for name, want := range map[string]int{"bashws.json": 1, "bashws_error.json": 0} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/id":
				_, _ = w.Write([]byte("abc123\n"))
			case r.URL.Path == "/dnsleak/test/abc123":
				_, _ = w.Write(fixture(t, name))
			default:
				http.NotFound(w, r)
			}
		}))
		l := &fakeLookup{}
		p := &Bashws{BaseURL: srv.URL, Client: srv.Client()}
		obs, err := p.Observe(context.Background(), l)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(obs.Resolvers) != want {
			t.Errorf("%s: %+v", name, obs.Resolvers)
		}
		if len(l.names) != 12 || l.names[0] != "ip4 1.abc123.bash.ws" {
			t.Errorf("lookups: %v", l.names)
		}
		if want == 1 && (obs.Resolvers[0].ASN != "AS64501" || obs.Resolvers[0].Org != "Example ISP") {
			t.Errorf("%+v", obs.Resolvers[0])
		}
	}
}

func TestTunnelLikely(t *testing.T) {
	cases := []struct {
		goos string
		i    Iface
		want bool
	}{
		{"darwin", Iface{Name: "utun4"}, true},
		{"linux", Iface{Name: "wg0"}, true},
		{"linux", Iface{Name: "tun0"}, true},
		{"linux", Iface{Name: "eth0"}, false},
		{"darwin", Iface{Name: "en0"}, false},
		{"windows", Iface{Name: "WireGuard Tunnel"}, true},
		{"windows", Iface{Name: "OpenVPN TAP"}, true},
		{"windows", Iface{Name: "Wi-Fi"}, false},
		{"linux", Iface{Name: "eth0"}, false},
	}
	for _, c := range cases {
		if got := TunnelLikely(c.goos, c.i); got != c.want {
			t.Errorf("%s %+v: got %v", c.goos, c.i, got)
		}
	}
}

func TestParseExpectations(t *testing.T) {
	got, err := ParseExpectations([]string{"ip:1.2.3.4", "asn:as13335", "country:de"})
	if err != nil || len(got) != 3 || got[1].Value != "AS13335" || got[2].Value != "DE" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"1.2.3.4", "ip:nope", "asn:13335", "country:DEU", "host:x"} {
		if _, err := ParseExpectations([]string{bad}); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func codes(fs []domain.Finding) string {
	var c []string
	for _, f := range fs {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

func TestRules(t *testing.T) {
	ok := func(f Family, ip, asn, cc, iface string, tun bool) Egress {
		return Egress{Family: f, Status: StatusOK, IP: ip, ASN: asn, Country: cc, Interface: iface, TunnelLikely: tun}
	}
	exp, _ := ParseExpectations([]string{"country:DE"})
	cases := []struct {
		name   string
		egress []Egress
		dns    *DNS
		exp    []Expectation
		want   string
	}{
		{"clean", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "utun3", true), ok(IPv6, "2001:db8::9", "AS1", "DE", "utun3", true)}, nil, nil, ""},
		{"family mismatch", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "utun3", true), ok(IPv6, "2001:db8::9", "AS2", "IR", "utun3", true)}, nil, nil, RuleEgressFamilyMismatch},
		{"outside tunnel", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "utun3", true), ok(IPv6, "2001:db8::9", "AS1", "DE", "en0", false)}, nil, nil, RuleEgressOutsideTunnel},
		{"outside tunnel missing interface", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "utun3", true), ok(IPv6, "2001:db8::9", "AS1", "DE", "", false)}, nil, nil, ""},
		{"one family not routable", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "en0", false), {Family: IPv6, Status: StatusNotRoutable}}, nil, nil, ""},
		{"expectation", []Egress{ok(IPv4, "203.0.113.9", "AS1", "IR", "en0", false)}, nil, exp, RuleEgressExpectationMismatch},
		{"expectation met", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "en0", false)}, nil, exp, ""},
		{"not observed", nil, &DNS{Provider: "x", Status: "not_observed"}, nil, RuleDNSNotObserved},
		{"resolver asn", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "", false)}, &DNS{Provider: "x", Status: "observed", Resolvers: []Resolver{{IP: "198.51.100.7", ASN: "AS2", Country: "IR"}}}, nil, RuleDNSResolverASNDiffers},
		{"public resolver ok", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "", false)}, &DNS{Provider: "x", Status: "observed", Resolvers: []Resolver{{IP: "8.8.8.8", ASN: "AS15169"}}}, nil, ""},
		// --expect-egress describes the egress address only. A resolver in
		// another network must not make the command fail.
		{"resolver country outside expectation", []Egress{ok(IPv4, "203.0.113.9", "AS1", "DE", "utun3", true)}, &DNS{Provider: "x", Status: "observed", Resolvers: []Resolver{{IP: "198.51.100.7", ASN: "AS1", Country: "IR"}}}, exp, ""},
		{"public resolver outside expectation", nil, &DNS{Provider: "x", Status: "observed", Resolvers: []Resolver{{IP: "8.8.8.8", ASN: "AS15169", Country: "US"}}}, exp, ""},
	}
	for _, c := range cases {
		if got := codes(Evaluate(c.egress, c.dns, nil, c.exp)); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

type fakeIP struct {
	info map[Family]IPInfo
	errs map[Family]error
}

func (f fakeIP) Name() string    { return "fake" }
func (f fakeIP) Hosts() []string { return []string{"ip.example"} }
func (f fakeIP) Lookup(_ context.Context, fam Family) (IPInfo, error) {
	if err := f.errs[fam]; err != nil {
		return IPInfo{}, err
	}
	return f.info[fam], nil
}
func (f fakeIP) Describe(_ context.Context, ip string) (IPInfo, error) {
	return IPInfo{IP: ip, ASN: "AS64501", Org: "Example ISP", Country: "IR"}, nil
}

type fakeRoutes map[Family]Iface

func (f fakeRoutes) Interface(_ context.Context, fam Family, _ net.IP) (Iface, error) {
	return f[fam], nil
}

type fakeDNS struct {
	obs DNSObservation
	err error
}

func (f fakeDNS) Name() string    { return "fakedns" }
func (f fakeDNS) Hosts() []string { return []string{"dns.example"} }
func (f fakeDNS) Observe(context.Context, Lookuper) (DNSObservation, error) {
	return f.obs, f.err
}

func TestRunFindsLeak(t *testing.T) {
	old := hostGOOS
	hostGOOS = "darwin"
	defer func() { hostGOOS = old }()
	rep, err := Run(context.Background(), Options{
		Tests: []string{TestIP, TestDNS},
		IP: fakeIP{info: map[Family]IPInfo{
			IPv4: {IP: "203.0.113.9", ASN: "AS64500", Country: "DE"},
			IPv6: {IP: "2001:db8::9", ASN: "AS64501", Country: "IR"},
		}},
		DNS:    fakeDNS{obs: DNSObservation{Resolvers: []IPInfo{{IP: "198.51.100.7"}}}},
		Lookup: &fakeLookup{},
		Routes: fakeRoutes{IPv4: {Name: "utun3"}, IPv6: {Name: "en0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := codes(rep.Findings)
	for _, w := range []string{RuleEgressFamilyMismatch, RuleEgressOutsideTunnel, RuleDNSResolverASNDiffers} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}
	if !rep.Actionable() || rep.Egress[0].Interface != "utun3" || !rep.Egress[0].TunnelLikely {
		t.Errorf("%+v", rep.Egress)
	}
	if len(rep.Providers) != 3 {
		t.Errorf("providers: %+v", rep.Providers)
	}
}

func TestRunNotRoutableAndUnreachable(t *testing.T) {
	rep, err := Run(context.Background(), Options{
		Tests:  []string{TestIP},
		IP:     fakeIP{info: map[Family]IPInfo{IPv4: {IP: "203.0.113.9"}}, errs: map[Family]error{IPv6: ErrNotRoutable}},
		Lookup: &fakeLookup{}, Routes: fakeRoutes{},
	})
	if err != nil || rep.Egress[1].Status != StatusNotRoutable || rep.Actionable() {
		t.Fatalf("%v %+v", err, rep.Egress)
	}
	_, err = Run(context.Background(), Options{
		Tests:  []string{TestIP},
		IP:     fakeIP{errs: map[Family]error{IPv4: ErrUnreachable, IPv6: ErrNotRoutable}},
		Lookup: &fakeLookup{}, Routes: fakeRoutes{},
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
	_, err = Run(context.Background(), Options{
		Tests: []string{TestDNS}, IP: fakeIP{}, DNS: fakeDNS{err: ErrUnreachable}, Lookup: &fakeLookup{},
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
}

func TestRunDNSNotObserved(t *testing.T) {
	rep, err := Run(context.Background(), Options{Tests: []string{TestDNS}, DNS: fakeDNS{}, Lookup: &fakeLookup{}})
	if err != nil || rep.DNS.Status != "not_observed" || codes(rep.Findings) != RuleDNSNotObserved || rep.Actionable() {
		t.Fatalf("%v %+v %+v", err, rep.DNS, rep.Findings)
	}
}

func TestPlanDisclosesHosts(t *testing.T) {
	p := Plan(Options{Tests: []string{TestIP}, IP: fakeIP{}, DNS: fakeDNS{}})
	if len(p) != 1 || p[0].Host != "ip.example" {
		t.Fatalf("%+v", p)
	}
}

func TestOSRoutesFindsInterface(t *testing.T) {
	r := OSRoutes{
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return fakeConn{local: &net.UDPAddr{IP: net.ParseIP("10.8.0.2")}}, nil
		},
		Interfaces: func() ([]net.Interface, error) {
			return []net.Interface{{Name: "en0"}, {Name: "utun4"}}, nil
		},
		Addrs: func(i net.Interface) ([]net.Addr, error) {
			if i.Name == "utun4" {
				return []net.Addr{&net.IPNet{IP: net.ParseIP("10.8.0.2"), Mask: net.CIDRMask(24, 32)}}, nil
			}
			return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)}}, nil
		},
	}
	i, err := r.Interface(context.Background(), IPv4, net.ParseIP("192.0.2.1"))
	if err != nil || i.Name != "utun4" {
		t.Fatalf("%+v %v", i, err)
	}
	r.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connect: network is unreachable")
	}
	if _, err := r.Interface(context.Background(), IPv6, net.ParseIP("2001:db8::1")); !errors.Is(err, ErrNotRoutable) {
		t.Fatalf("got %v", err)
	}
}

type fakeConn struct {
	net.Conn
	local net.Addr
}

func (c fakeConn) LocalAddr() net.Addr { return c.local }
func (c fakeConn) Close() error        { return nil }

type fakeRTC struct {
	res webrtc.Result
	err error
}

func (fakeRTC) STUN() string { return "stun.example:3478" }
func (f fakeRTC) Run(context.Context) (webrtc.Result, error) {
	return f.res, f.err
}

func TestWebRTCRules(t *testing.T) {
	egress := []Egress{{Family: IPv4, Status: StatusOK, IP: "203.0.113.9"}}
	cand := func(typ, ip, fam string, mdns bool) webrtc.Candidate {
		return webrtc.Candidate{Type: typ, IP: ip, Family: fam, MDNS: mdns}
	}
	cases := []struct {
		name string
		rtc  *WebRTC
		want string
	}{
		{"mdns hidden", &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{cand("host", "a.local", "", true), cand("srflx", "203.0.113.9", "ipv4", false)}}, ""},
		{"local exposed", &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{cand("host", "192.168.1.5", "ipv4", false)}}, RuleWebRTCLocalExposed},
		{"cgnat exposed", &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{cand("host", "100.72.1.5", "ipv4", false)}}, RuleWebRTCLocalExposed},
		{"public differs", &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{cand("srflx", "198.51.100.4", "ipv4", false)}}, RuleWebRTCPublicDiffers},
		{"no egress for family", &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{cand("srflx", "2001:db8::4", "ipv6", false)}}, ""},
		{"not completed", &WebRTC{Status: WebRTCNotCompleted}, RuleWebRTCNotCompleted},
	}
	for _, c := range cases {
		if got := codes(Evaluate(egress, nil, c.rtc, nil)); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestRunWebRTC(t *testing.T) {
	rep, err := Run(context.Background(), Options{
		Tests:  []string{TestIP, TestWebRTC},
		IP:     fakeIP{info: map[Family]IPInfo{IPv4: {IP: "203.0.113.9"}}, errs: map[Family]error{IPv6: ErrNotRoutable}},
		WebRTC: fakeRTC{res: webrtc.Result{UserAgent: "UA", Candidates: []webrtc.Candidate{{Type: "srflx", IP: "198.51.100.4", Family: "ipv4"}}}},
		Lookup: &fakeLookup{}, Routes: fakeRoutes{},
	})
	if err != nil || rep.WebRTC == nil || rep.WebRTC.Status != WebRTCCompleted || codes(rep.Findings) != RuleWebRTCPublicDiffers {
		t.Fatalf("%v %+v %+v", err, rep.WebRTC, rep.Findings)
	}
	rep, err = Run(context.Background(), Options{Tests: []string{TestWebRTC}, WebRTC: fakeRTC{err: webrtc.ErrNotCompleted}, Lookup: &fakeLookup{}})
	if err != nil || rep.WebRTC.Status != WebRTCNotCompleted || codes(rep.Findings) != RuleWebRTCNotCompleted || rep.Actionable() {
		t.Fatalf("%v %+v", err, rep.WebRTC)
	}
}

func TestWindowsTunnelNames(t *testing.T) {
	for name, want := range map[string]bool{
		"WireGuard Tunnel": true, "wintun": true, "TAP-Windows Adapter": true, "tap0": true,
		"Local Area Connection* 3 isatap": false, "Teredo Tunneling Pseudo-Interface": false,
		"Ethernet": false, "Wi-Fi": false, "work": false,
	} {
		if got := TunnelLikely("windows", Iface{Name: name}); got != want {
			t.Errorf("%q: got %v", name, got)
		}
	}
}

func TestExpectationPassesWhenAnyFamilyMatches(t *testing.T) {
	exp, _ := ParseExpectations([]string{"ip:203.0.113.9"})
	egress := []Egress{
		{Family: IPv4, Status: StatusOK, IP: "203.0.113.9"},
		{Family: IPv6, Status: StatusOK, IP: "2001:db8::9"},
	}
	if got := codes(Evaluate(egress, nil, nil, exp)); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestWebRTCDuplicateCandidatesGiveOneFinding(t *testing.T) {
	egress := []Egress{{Family: IPv4, Status: StatusOK, IP: "203.0.113.9"}}
	c := webrtc.Candidate{Type: "srflx", IP: "198.51.100.4", Family: "ipv4"}
	h := webrtc.Candidate{Type: "host", IP: "192.168.1.5", Family: "ipv4"}
	got := codes(Evaluate(egress, nil, &WebRTC{Status: WebRTCCompleted, Candidates: []webrtc.Candidate{c, c, h, h}}, nil))
	if got != RuleWebRTCLocalExposed+","+RuleWebRTCPublicDiffers {
		t.Fatalf("got %q", got)
	}
}

func TestDescribeKeepsProviderDataWhenEmpty(t *testing.T) {
	rep, err := Run(context.Background(), Options{
		Tests: []string{TestDNS}, IP: emptyDescribe{},
		DNS:    fakeDNS{obs: DNSObservation{Resolvers: []IPInfo{{IP: "198.51.100.7", ASN: "AS64501", Org: "Example ISP", Country: "IR"}}}},
		Lookup: &fakeLookup{},
	})
	if err != nil || rep.DNS.Resolvers[0].ASN != "AS64501" || rep.DNS.Resolvers[0].Country != "IR" {
		t.Fatalf("%v %+v", err, rep.DNS)
	}
}

type emptyDescribe struct{ fakeIP }

func (emptyDescribe) Describe(context.Context, string) (IPInfo, error) { return IPInfo{}, nil }
