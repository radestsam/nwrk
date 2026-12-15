package leak

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
)

func newRunID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "run-" + hex.EncodeToString(b[:])
}

// Run makes the tests in o.Tests and returns the report. When a provider
// cannot be reached, the report still holds what was seen, and the error
// wraps ErrUnreachable.
func Run(ctx context.Context, o Options) (*Report, error) {
	if o.Lookup == nil {
		o.Lookup = net.DefaultResolver
	}
	if o.Routes == nil {
		o.Routes = OSRoutes{}
	}
	rep := &Report{
		SchemaVersion: domain.SchemaVersion,
		Kind:          ReportKind,
		Run: RunInfo{
			ID:          newRunID(),
			StartedAt:   time.Now().UTC(),
			Command:     "security leak",
			ToolVersion: o.ToolVersion,
			Platform:    domain.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH},
		},
		Egress:    []Egress{},
		Providers: Plan(o),
		Findings:  []domain.Finding{},
	}
	var runErr error
	note := func(err error) {
		if runErr == nil {
			runErr = err
		}
	}

	if o.has(TestIP) && o.IP != nil {
		rep.Egress, runErr = runIP(ctx, o)
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	if o.has(TestDNS) && o.DNS != nil {
		d, err := runDNS(ctx, o)
		rep.DNS = d
		if err != nil {
			note(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	if o.has(TestWebRTC) && o.WebRTC != nil {
		rep.WebRTC = runWebRTC(ctx, o)
		if err := ctx.Err(); err != nil {
			return rep, err
		}
	}
	rep.Findings = Evaluate(rep.Egress, rep.DNS, rep.WebRTC, o.Expect)
	rep.Run.EndedAt = time.Now().UTC()
	return rep, runErr
}

func runIP(ctx context.Context, o Options) ([]Egress, error) {
	var out []Egress
	var unreachable error
	ok := 0
	for _, f := range []Family{IPv4, IPv6} {
		e := Egress{Family: f}
		info, err := o.IP.Lookup(ctx, f)
		switch {
		case err == nil:
			e.Status = StatusOK
			e.IP, e.ASN, e.Org, e.Country = info.IP, info.ASN, info.Org, info.Country
			ok++
			routeFor(ctx, o, f, &e)
		case errors.Is(err, ErrNotRoutable):
			e.Status = StatusNotRoutable
		default:
			e.Status = StatusUnreachable
			e.Error = err.Error()
			if unreachable == nil {
				unreachable = err
			}
		}
		out = append(out, e)
		if ctx.Err() != nil {
			return out, nil
		}
	}
	// One family that works is enough to run. When no family works and one
	// of them failed, the provider is unreachable.
	if ok == 0 && unreachable != nil {
		return out, fmt.Errorf("IP test: %w", unreachable)
	}
	return out, nil
}

// routeFor records the interface that carries the traffic to the provider.
func routeFor(ctx context.Context, o Options, f Family, e *Egress) {
	hosts := o.IP.Hosts()
	if len(hosts) == 0 {
		return
	}
	ips, err := o.Lookup.LookupIP(ctx, f.lookupNetwork(), hosts[0])
	if err != nil || len(ips) == 0 {
		return
	}
	i, err := o.Routes.Interface(ctx, f, ips[0])
	if err != nil {
		return
	}
	e.Interface = i.Name
	e.TunnelLikely = TunnelLikely(hostGOOS, i)
}

func runDNS(ctx context.Context, o Options) (*DNS, error) {
	d := &DNS{Provider: o.DNS.Name(), Resolvers: []Resolver{}}
	obs, err := o.DNS.Observe(ctx, o.Lookup)
	if err != nil {
		d.Status = StatusUnreachable
		d.Error = err.Error()
		return d, fmt.Errorf("DNS test: %w", err)
	}
	d.ECS = obs.ECS
	if len(obs.Resolvers) == 0 {
		d.Status = "not_observed"
		return d, nil
	}
	d.Status = "observed"
	for _, r := range obs.Resolvers {
		if o.IP != nil && ctx.Err() == nil {
			if more, err := o.IP.Describe(ctx, r.IP); err == nil {
				// Keep what the DNS provider reported when ifconfig.co has no value.
				if more.ASN != "" {
					r.ASN = more.ASN
				}
				if more.Org != "" {
					r.Org = more.Org
				}
				if more.Country != "" {
					r.Country = more.Country
				}
			}
		}
		d.Resolvers = append(d.Resolvers, Resolver(r))
	}
	return d, nil
}

func runWebRTC(ctx context.Context, o Options) *WebRTC {
	w := &WebRTC{STUN: o.WebRTC.STUN(), Status: WebRTCCompleted, Candidates: []webrtc.Candidate{}}
	res, err := o.WebRTC.Run(ctx)
	if err != nil {
		w.Status = WebRTCNotCompleted
		return w
	}
	w.UserAgent = res.UserAgent
	if res.Candidates != nil {
		w.Candidates = res.Candidates
	}
	return w
}

// BrowserRunner is the WebRTCRunner that opens the local page in the
// browser of the user.
type BrowserRunner struct {
	Server STUNServer
	// NoOpen prints the page URL and does not open the browser.
	NoOpen bool
	// ShowURL receives the page URL when the user must open it by hand.
	ShowURL func(url string)
	// Wait is the longest wait for the browser. Default: 30 seconds.
	Wait time.Duration
}

// STUN implements WebRTCRunner.
func (b BrowserRunner) STUN() string { return b.Server.Addr }

// Run implements WebRTCRunner.
func (b BrowserRunner) Run(ctx context.Context) (webrtc.Result, error) {
	return webrtc.Collector{STUN: b.Server.Addr, NoOpen: b.NoOpen, ShowURL: b.ShowURL, Wait: b.Wait}.Run(ctx)
}
