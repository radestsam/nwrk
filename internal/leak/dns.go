package leak

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// DNS provider names for --dns-provider.
const (
	DNSIpleak = "ipleak"
	DNSBashws = "bashws"
)

// ValidDNSProvider reports whether v is a known --dns-provider value.
func ValidDNSProvider(v string) bool { return v == DNSIpleak || v == DNSBashws }

func randomLabel(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

var asnPrefix = regexp.MustCompile(`(?i)^AS\d+`)

// splitASN splits "AS15169 Google LLC" into "AS15169" and "Google LLC".
func splitASN(s string) (asn, org string) {
	s = strings.TrimSpace(s)
	if m := asnPrefix.FindString(s); m != "" {
		return strings.ToUpper(m), strings.TrimSpace(s[len(m):])
	}
	return "", s
}

func fetchJSON(ctx context.Context, c *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nw")
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %s", ErrUnreachable, resp.Request.URL.Hostname(), resp.Status)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: %s sent an answer nw cannot read", ErrUnreachable, resp.Request.URL.Hostname())
	}
	return nil
}

func lookupBoth(ctx context.Context, l Lookuper, host string) {
	// A and AAAA are separate queries. Errors do not matter here: the
	// provider reports what it saw.
	_, _ = l.LookupIP(ctx, IPv4.lookupNetwork(), host)
	_, _ = l.LookupIP(ctx, IPv6.lookupNetwork(), host)
}

// Ipleak is the DNS provider that uses ipleak.net.
type Ipleak struct {
	// URLFor builds the detection URL for a random label. Default:
	// https://<label>.ipleak.net/dnsdetection/. Tests replace it.
	URLFor  func(label string) string
	Timeout time.Duration
	Client  *http.Client
}

func (p *Ipleak) Name() string    { return "ipleak.net" }
func (p *Ipleak) Hosts() []string { return []string{"ipleak.net"} }

func (p *Ipleak) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	t := p.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return &http.Client{Timeout: t}
}

// Observe asks ipleak.net which resolvers asked for a random name.
func (p *Ipleak) Observe(ctx context.Context, l Lookuper) (DNSObservation, error) {
	label := randomLabel(40)
	url := "https://" + label + ".ipleak.net/dnsdetection/"
	if p.URLFor != nil {
		url = p.URLFor(label)
	}
	lookupBoth(ctx, l, label+".ipleak.net")
	var doc struct {
		IP json.RawMessage `json:"ip"`
	}
	if err := fetchJSON(ctx, p.client(), url, &doc); err != nil {
		return DNSObservation{}, err
	}
	return DNSObservation{Resolvers: parseResolvers(doc.IP)}, nil
}

// parseResolvers reads the resolver list in the shapes the services use: a
// list of addresses, a list of objects with an "ip" field, or an object
// whose keys are addresses.
func parseResolvers(raw json.RawMessage) []IPInfo {
	if len(raw) == 0 {
		return nil
	}
	var strs []string
	if json.Unmarshal(raw, &strs) == nil {
		var out []IPInfo
		for _, s := range strs {
			if s != "" {
				out = append(out, IPInfo{IP: s})
			}
		}
		return out
	}
	var objs []struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		ASN     string `json:"asn"`
	}
	if json.Unmarshal(raw, &objs) == nil {
		var out []IPInfo
		for _, o := range objs {
			if o.IP == "" {
				continue
			}
			asn, org := splitASN(o.ASN)
			out = append(out, IPInfo{IP: o.IP, ASN: asn, Org: org, Country: o.Country})
		}
		return out
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) == nil {
		var out []IPInfo
		for ip := range m {
			out = append(out, IPInfo{IP: ip})
		}
		sortInfos(out)
		return out
	}
	return nil
}

func sortInfos(v []IPInfo) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j].IP < v[j-1].IP; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// Bashws is the DNS provider that uses bash.ws.
type Bashws struct {
	// BaseURL overrides https://bash.ws, for tests.
	BaseURL string
	// Domain overrides the test domain bash.ws, for tests.
	Domain  string
	Timeout time.Duration
	Client  *http.Client
}

func (p *Bashws) Name() string    { return "bash.ws" }
func (p *Bashws) Hosts() []string { return []string{"bash.ws"} }

func (p *Bashws) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	t := p.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return &http.Client{Timeout: t}
}

// Observe makes six lookups below a session name and reads what bash.ws saw.
func (p *Bashws) Observe(ctx context.Context, l Lookuper) (DNSObservation, error) {
	base := p.BaseURL
	if base == "" {
		base = "https://bash.ws"
	}
	domain := p.Domain
	if domain == "" {
		domain = "bash.ws"
	}
	c := p.client()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/id", nil)
	if err != nil {
		return DNSObservation{}, err
	}
	req.Header.Set("User-Agent", "nw")
	resp, err := c.Do(req)
	if err != nil {
		return DNSObservation{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	resp.Body.Close()
	id := strings.TrimSpace(string(b))
	if err != nil || resp.StatusCode != http.StatusOK || id == "" || strings.ContainsAny(id, " /\n<{") {
		return DNSObservation{}, fmt.Errorf("%w: bash.ws did not give a test id", ErrUnreachable)
	}
	for n := 1; n <= 6; n++ {
		lookupBoth(ctx, l, fmt.Sprintf("%d.%s.%s", n, id, domain))
	}
	var doc any
	if err := fetchJSON(ctx, c, base+"/dnsleak/test/"+id+"?json", &doc); err != nil {
		return DNSObservation{}, err
	}
	return parseBashws(doc), nil
}

// parseBashws reads the bash.ws result: a list of entries, where entries
// of type "dns" are resolvers. An object with an "error" field means that
// bash.ws saw no resolver.
func parseBashws(doc any) DNSObservation {
	list, ok := doc.([]any)
	if !ok {
		return DNSObservation{}
	}
	var o DNSObservation
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t != "" && t != "dns" {
			continue
		}
		ip, _ := m["ip"].(string)
		if ip == "" {
			continue
		}
		asn, org := splitASN(str(m["asn"]))
		country := str(m["country"])
		if country == "" {
			country = str(m["country_name"])
		}
		o.Resolvers = append(o.Resolvers, IPInfo{IP: ip, ASN: asn, Org: org, Country: country})
	}
	return o
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
