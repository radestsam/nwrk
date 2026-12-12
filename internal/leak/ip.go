package leak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// IfconfigHost is the host of the default IP provider.
const IfconfigHost = "ifconfig.co"

// Ifconfig is the IP provider that uses ifconfig.co.
type Ifconfig struct {
	// BaseURL overrides https://ifconfig.co, for tests.
	BaseURL string
	// Timeout is the deadline of one request. Default: 10 seconds.
	Timeout time.Duration
	// Client overrides the HTTP client for every family, for tests.
	Client *http.Client
}

func (p *Ifconfig) Name() string    { return IfconfigHost }
func (p *Ifconfig) Hosts() []string { return []string{IfconfigHost} }

func (p *Ifconfig) base() string {
	if p.BaseURL != "" {
		return p.BaseURL
	}
	return "https://" + IfconfigHost
}

func (p *Ifconfig) client(f Family) *http.Client {
	if p.Client != nil {
		return p.Client
	}
	t := p.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return httpClient(f, t)
}

// ifconfigDoc holds the fields of the ifconfig.co JSON that nw uses.
type ifconfigDoc struct {
	IP         string `json:"ip"`
	CountryISO string `json:"country_iso"`
	ASN        string `json:"asn"`
	ASNOrg     string `json:"asn_org"`
}

func (p *Ifconfig) get(ctx context.Context, c *http.Client, path string) (IPInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base()+path, nil)
	if err != nil {
		return IPInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nw")
	resp, err := c.Do(req)
	if err != nil {
		if notRoutable(err) {
			return IPInfo{}, ErrNotRoutable
		}
		return IPInfo{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return IPInfo{}, fmt.Errorf("%w: %s answered %s", ErrUnreachable, IfconfigHost, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return IPInfo{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	var d ifconfigDoc
	if err := json.Unmarshal(b, &d); err != nil || d.IP == "" {
		return IPInfo{}, fmt.Errorf("%w: %s sent an answer nw cannot read", ErrUnreachable, IfconfigHost)
	}
	return IPInfo{IP: d.IP, ASN: d.ASN, Org: d.ASNOrg, Country: d.CountryISO}, nil
}

// Lookup asks ifconfig.co once, over one IP family.
func (p *Ifconfig) Lookup(ctx context.Context, f Family) (IPInfo, error) {
	return p.get(ctx, p.client(f), "/json")
}

// Describe asks ifconfig.co about any address. It tries IPv4 first and
// IPv6 when IPv4 has no route.
func (p *Ifconfig) Describe(ctx context.Context, ip string) (IPInfo, error) {
	path := "/json?ip=" + url.QueryEscape(ip)
	info, err := p.get(ctx, p.client(IPv4), path)
	if errors.Is(err, ErrNotRoutable) {
		return p.get(ctx, p.client(IPv6), path)
	}
	return info, err
}
