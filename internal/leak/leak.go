// Package leak runs the tests of nw security leak: it shows what the
// network exposes when a VPN or proxy is in use.
//
// The package reports observations. A warning or error finding can come
// from a likely tunnel, a mismatch between the results, an address outside
// the expected egress, or a failed test. Results stay on this machine and
// are never part of a community contribution.
package leak

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
)

// Family names an IP address family in a report.
type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

// network returns the Go network name that forces the family.
func (f Family) network() string {
	if f == IPv6 {
		return "tcp6"
	}
	return "tcp4"
}

// lookupNetwork returns the network name for net.Resolver.LookupIP.
func (f Family) lookupNetwork() string {
	if f == IPv6 {
		return "ip6"
	}
	return "ip4"
}

// Egress statuses.
const (
	StatusOK          = "ok"
	StatusNotRoutable = "not_routable"
	StatusUnreachable = "unreachable"
)

// Errors that providers return.
var (
	// ErrNotRoutable means this machine has no route for the family.
	ErrNotRoutable = errors.New("not routable")
	// ErrUnreachable means the provider did not answer.
	ErrUnreachable = errors.New("provider unreachable")
)

// IPInfo describes one public address as the provider saw it.
type IPInfo struct {
	IP      string `json:"ip"`
	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
}

// IPProvider tells a client which public address it comes from.
type IPProvider interface {
	// Name is a short identifier, such as "ifconfig.co".
	Name() string
	// Hosts lists every host the provider contacts.
	Hosts() []string
	// Lookup asks for the public address of this machine over one family.
	// It returns ErrNotRoutable when the family has no route and
	// ErrUnreachable when the provider does not answer.
	Lookup(ctx context.Context, f Family) (IPInfo, error)
	// Describe looks up details of any address, to enrich DNS resolvers.
	Describe(ctx context.Context, ip string) (IPInfo, error)
}

// Lookuper resolves a name through the resolver that applications use.
type Lookuper interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// DNSObservation is what a DNS provider saw of the test lookups.
type DNSObservation struct {
	Resolvers []IPInfo
	ECS       string
}

// DNSProvider shows which resolvers reach an authoritative server.
type DNSProvider interface {
	Name() string
	Hosts() []string
	// Observe makes the test lookups through l and returns what the
	// provider saw. Lookups for each family are made separately.
	Observe(ctx context.Context, l Lookuper) (DNSObservation, error)
}

// STUNServer is a STUN server for the WebRTC test.
type STUNServer struct {
	Name string
	Addr string
}

// STUNServers lists the servers that --stun accepts. Google is the default
// because Cloudflare can be blocked in Iran.
var STUNServers = []STUNServer{
	{Name: "google", Addr: "stun.l.google.com:19302"},
	{Name: "cloudflare", Addr: "stun.cloudflare.com:3478"},
}

// LookupSTUN finds a STUN server by name.
func LookupSTUN(name string) (STUNServer, bool) {
	for _, s := range STUNServers {
		if s.Name == name {
			return s, true
		}
	}
	return STUNServer{}, false
}

// WebRTCRunner makes the browser gather WebRTC candidates.
type WebRTCRunner interface {
	// STUN is the host:port that the browser contacts.
	STUN() string
	// Run waits for the browser. It returns webrtc.ErrNotCompleted when the
	// browser does not answer in time.
	Run(ctx context.Context) (webrtc.Result, error)
}

// WebRTC statuses.
const (
	WebRTCCompleted    = "completed"
	WebRTCNotCompleted = "not_completed"
)

// WebRTC is the result of the WebRTC test.
type WebRTC struct {
	Status     string             `json:"status"`
	STUN       string             `json:"stun"`
	UserAgent  string             `json:"user_agent,omitempty"`
	Candidates []webrtc.Candidate `json:"candidates"`
}

// Provider modes of the leak.provider setting.
const (
	ProviderPublic = "public"
)

// ValidProvider reports whether v is a known value of leak.provider.
func ValidProvider(v string) bool { return v == ProviderPublic }

// Egress is the result of the IP test for one family.
type Egress struct {
	Family       Family `json:"family"`
	Status       string `json:"status"`
	IP           string `json:"ip,omitempty"`
	ASN          string `json:"asn,omitempty"`
	Org          string `json:"org,omitempty"`
	Country      string `json:"country,omitempty"`
	Interface    string `json:"interface,omitempty"`
	TunnelLikely bool   `json:"tunnel_likely"`
	Error        string `json:"error,omitempty"`
}

// Resolver is one resolver that the DNS provider saw.
type Resolver struct {
	IP      string `json:"ip"`
	ASN     string `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
}

// DNS is the result of the DNS test.
type DNS struct {
	Provider  string     `json:"provider"`
	Status    string     `json:"status"`
	Resolvers []Resolver `json:"resolvers"`
	ECS       string     `json:"ecs,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// ProviderUse tells which host nw contacts and why.
type ProviderUse struct {
	Host    string `json:"host"`
	Purpose string `json:"purpose"`
}

// Report is the document of report kind "leak".
type Report struct {
	SchemaVersion string           `json:"schema_version"`
	Kind          string           `json:"kind"`
	Run           RunInfo          `json:"run"`
	Egress        []Egress         `json:"egress"`
	DNS           *DNS             `json:"dns,omitempty"`
	WebRTC        *WebRTC          `json:"webrtc,omitempty"`
	Providers     []ProviderUse    `json:"providers"`
	Findings      []domain.Finding `json:"findings"`
}

// RunInfo describes one run of the command.
type RunInfo struct {
	ID          string          `json:"id"`
	StartedAt   time.Time       `json:"started_at"`
	EndedAt     time.Time       `json:"ended_at"`
	Command     string          `json:"command"`
	ToolVersion string          `json:"tool_version"`
	Platform    domain.Platform `json:"platform"`
}

// ReportKind is the value of Report.Kind.
const ReportKind = "leak"

// Actionable reports whether any finding is a warning or an error.
func (r *Report) Actionable() bool {
	for _, f := range r.Findings {
		if f.Severity.Actionable() {
			return true
		}
	}
	return false
}

// Test names for Options.Tests.
const (
	TestIP  = "ip"
	TestDNS = "dns"
	// TestWebRTC needs the IP test in the same run, to compare addresses.
	TestWebRTC = "webrtc"
)

// Options configure a run.
type Options struct {
	// Tests lists the tests to run: TestIP and TestDNS.
	Tests []string
	// IP and DNS are the providers. Both are required for their tests.
	IP  IPProvider
	DNS DNSProvider
	// WebRTC runs the browser test.
	WebRTC WebRTCRunner
	// Lookup is the OS resolver. Default: net.DefaultResolver.
	Lookup Lookuper
	// Routes finds the outgoing interface. Default: the OS route lookup.
	Routes RouteLooker
	// Expect holds the --expect-egress values.
	Expect []Expectation
	// ToolVersion is recorded in the report.
	ToolVersion string
}

func (o Options) has(test string) bool {
	for _, t := range o.Tests {
		if t == test {
			return true
		}
	}
	return false
}

// Plan lists the hosts that the run contacts, for --dry-run and for the
// disclosure on stderr. It contacts nothing.
func Plan(o Options) []ProviderUse {
	var out []ProviderUse
	seen := map[string]bool{}
	add := func(host, purpose string) {
		k := host + "\x00" + purpose
		if !seen[k] {
			seen[k] = true
			out = append(out, ProviderUse{Host: host, Purpose: purpose})
		}
	}
	if o.has(TestIP) && o.IP != nil {
		for _, h := range o.IP.Hosts() {
			add(h, "public address over IPv4 and IPv6")
		}
	}
	if o.has(TestDNS) && o.DNS != nil {
		for _, h := range o.DNS.Hosts() {
			add(h, "DNS resolver detection")
		}
		if o.IP != nil {
			for _, h := range o.IP.Hosts() {
				add(h, "details of the resolvers that were seen")
			}
		}
	}
	if o.has(TestWebRTC) && o.WebRTC != nil {
		add(o.WebRTC.STUN(), "WebRTC STUN server, contacted by your browser")
		add("127.0.0.1", "local page for the browser, never leaves this machine")
	}
	return out
}

// httpClient builds a client whose connections use only one family.
func httpClient(f Family, timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, f.network(), addr)
			},
			DisableKeepAlives: true,
			Proxy:             nil,
		},
	}
}

// notRoutable reports whether err means that this machine has no route
// for the address family. A failed name lookup is not a missing route: the
// provider may be filtered or its name may not resolve. Such an error is
// returned as ErrUnreachable.
func notRoutable(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "network is unreachable") ||
		strings.Contains(s, "no route to host") ||
		strings.Contains(s, "no suitable address") ||
		strings.Contains(s, "unreachable network") ||
		strings.Contains(s, "unreachable host") ||
		strings.Contains(s, "address family not supported")
}
