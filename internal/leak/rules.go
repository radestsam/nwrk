package leak

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak/webrtc"
)

// Rule IDs of the leak layer.
const (
	RuleEgressFamilyMismatch      = "EGRESS_FAMILY_MISMATCH"
	RuleEgressOutsideTunnel       = "EGRESS_OUTSIDE_TUNNEL"
	RuleEgressExpectationMismatch = "EGRESS_EXPECTATION_MISMATCH"
	RuleDNSResolverASNDiffers     = "DNS_RESOLVER_ASN_DIFFERS"
	RuleDNSNotObserved            = "DNS_RESOLVER_NOT_OBSERVED"
	RuleWebRTCLocalExposed        = "WEBRTC_LOCAL_ADDRESS_EXPOSED"
	RuleWebRTCPublicDiffers       = "WEBRTC_PUBLIC_ADDRESS_DIFFERS"
	RuleWebRTCNotCompleted        = "WEBRTC_NOT_COMPLETED"
)

// RuleIDs lists every rule of this package, for documentation checks.
var RuleIDs = []string{
	RuleEgressFamilyMismatch,
	RuleEgressOutsideTunnel,
	RuleEgressExpectationMismatch,
	RuleDNSResolverASNDiffers,
	RuleDNSNotObserved,
	RuleWebRTCLocalExposed,
	RuleWebRTCPublicDiffers,
	RuleWebRTCNotCompleted,
}

// RuleVersion is the version of all leak rules.
const RuleVersion = 1

// publicResolverASNs lists operators of well-known public resolvers. A
// resolver of one of these operators is not a surprise.
var publicResolverASNs = map[string]string{
	"AS15169":  "Google",
	"AS13335":  "Cloudflare",
	"AS19281":  "Quad9",
	"AS36692":  "OpenDNS",
	"AS212772": "AdGuard",
	"AS205157": "AdGuard",
}

// KnownPublicResolver reports whether the ASN belongs to a well-known
// public resolver operator.
func KnownPublicResolver(asn string) bool {
	_, ok := publicResolverASNs[strings.ToUpper(asn)]
	return ok
}

// Evaluate applies the rules to the results and returns findings with
// stable IDs.
func Evaluate(egress []Egress, dns *DNS, rtc *WebRTC, exp []Expectation) []domain.Finding {
	// A report with no finding must hold an empty list, not null.
	out := []domain.Finding{}
	add := func(code string, sev domain.Severity, summary string, caveats ...string) {
		out = append(out, domain.Finding{
			ID:             fmt.Sprintf("f-%03d", len(out)+1),
			Code:           code,
			RuleVersion:    RuleVersion,
			Layer:          "leak",
			Severity:       sev,
			Summary:        summary,
			MeasurementIDs: []string{},
			Caveats:        caveats,
		})
	}

	var v4, v6 *Egress
	for i := range egress {
		e := &egress[i]
		if e.Status != StatusOK {
			continue
		}
		if e.Family == IPv4 {
			v4 = e
		} else {
			v6 = e
		}
	}

	if v4 != nil && v6 != nil && (differ(v4.ASN, v6.ASN) || differ(v4.Country, v6.Country)) {
		add(RuleEgressFamilyMismatch, domain.SeverityWarning,
			fmt.Sprintf("Your IPv4 address and IPv6 address leave the internet through different networks: %s (%s) and %s (%s).", who(v4), v4.Country, who(v6), v6.Country),
			"Some networks use different providers for IPv4 and IPv6 on purpose.",
			"A VPN can have a different exit for each address type.")
	}

	if v4 != nil && v6 != nil && v4.Interface != "" && v6.Interface != "" && v4.TunnelLikely != v6.TunnelLikely {
		t, p := v4, v6
		if v6.TunnelLikely {
			t, p = v6, v4
		}
		add(RuleEgressOutsideTunnel, domain.SeverityWarning,
			fmt.Sprintf("Your %s address goes through %s (likely your VPN), but your %s address goes through %s.", fam(t.Family), t.Interface, fam(p.Family), p.Interface),
			"Interface names only suggest a VPN. A name like utun or tun can be something else.",
			"Some VPN apps leave one address type outside the tunnel on purpose.")
	}

	if len(exp) > 0 {
		// Any match passes: an ip: value fits one address family only.
		var seen []string
		matched := false
		for _, e := range egress {
			if e.Status != StatusOK {
				continue
			}
			if matchAny(exp, e.IP, e.ASN, e.Country) {
				matched = true
			}
			seen = append(seen, fmt.Sprintf("%s %s (%s, %s)", fam(e.Family), e.IP, orDash(e.ASN), orDash(e.Country)))
		}
		if len(seen) > 0 && !matched {
			add(RuleEgressExpectationMismatch, domain.SeverityError,
				fmt.Sprintf("Your public address is not the address you expected with --expect-egress (seen: %s).", strings.Join(seen, "; ")),
				"The provider's database can be out of date for an address range.")
		}
	}

	if dns != nil {
		switch dns.Status {
		case "not_observed":
			add(RuleDNSNotObserved, domain.SeverityInfo,
				fmt.Sprintf("%s saw no DNS server. nw cannot tell whether DNS leaks.", dns.Provider),
				"A VPN with fake-IP DNS answers locally, so the lookup never leaves this computer.",
				"A cached answer does not leave this computer either.",
				"The network can block the test names.",
				"nw looks up the test names with its own Go resolver. On macOS and Linux that resolver reads /etc/resolv.conf, so it can differ from the resolver your apps use.")
		case "observed":
			var egressASN string
			for _, e := range egress {
				if e.Status == StatusOK && e.ASN != "" {
					egressASN = e.ASN
					break
				}
			}
			if egressASN != "" {
				var others []string
				for _, r := range dns.Resolvers {
					if r.ASN != "" && differ(r.ASN, egressASN) && !KnownPublicResolver(r.ASN) {
						others = append(others, fmt.Sprintf("%s (%s %s)", r.IP, r.ASN, r.Org))
					}
				}
				if len(others) > 0 {
					sort.Strings(others)
					add(RuleDNSResolverASNDiffers, domain.SeverityWarning,
						fmt.Sprintf("Your DNS lookups use %s, a different network from your public address (%s).", strings.Join(others, ", "), egressASN),
						"This is normal when your VPN does not send DNS through the tunnel.",
						"A VPN can use another operator's DNS server on purpose.")
				}
			}
			// --expect-egress describes the egress address only. A resolver
			// normally belongs to another network, so nw does not compare it
			// with the expectation.
		}
	}
	if rtc != nil {
		evaluateWebRTC(rtc, egress, add)
	}
	return out
}

func differ(a, b string) bool { return a != "" && b != "" && !strings.EqualFold(a, b) }

func who(e *Egress) string {
	if e.Org != "" {
		return e.ASN + " " + e.Org
	}
	return orDash(e.ASN)
}

func fam(f Family) string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

func orDash(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// isLocalAddress reports whether ip is a private, link-local or shared
// (carrier-grade NAT) address: an address of a local network.
func isLocalAddress(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func evaluateWebRTC(rtc *WebRTC, egress []Egress, add func(code string, sev domain.Severity, summary string, caveats ...string)) {
	if rtc.Status != WebRTCCompleted {
		add(RuleWebRTCNotCompleted, domain.SeverityInfo,
			"The browser did not answer in time, so nw has no browser leak result.",
			"The browser may not have opened, or it can block WebRTC.",
			"A browser extension can stop the page.",
			"The network can block the address server.")
		return
	}
	// A browser can report the same candidate more than once.
	var candidates []webrtc.Candidate
	seenCand := map[string]bool{}
	for _, c := range rtc.Candidates {
		k := c.Type + "|" + c.IP
		if !seenCand[k] {
			seenCand[k] = true
			candidates = append(candidates, c)
		}
	}
	var local []string
	for _, c := range candidates {
		if c.Type == "host" && !c.MDNS && isLocalAddress(c.IP) {
			local = append(local, c.IP)
		}
	}
	if len(local) > 0 {
		add(RuleWebRTCLocalExposed, domain.SeverityWarning,
			fmt.Sprintf("Your browser shares your local network address through WebRTC: %s.", strings.Join(local, ", ")),
			"Any web page can read this address, and a VPN does not hide it.",
			"Some browsers hide it with a .local name by default. nw does not report those.")
	}
	for _, c := range candidates {
		if c.Type != "srflx" || c.Family == "" {
			continue
		}
		for _, e := range egress {
			if string(e.Family) == c.Family && e.Status == StatusOK && e.IP != "" && !sameIP(e.IP, c.IP) {
				add(RuleWebRTCPublicDiffers, domain.SeverityError,
					fmt.Sprintf("Your browser uses the %s address %s, but the address test saw %s.", fam(e.Family), c.IP, e.IP),
					"The browser can use another route, for example a browser proxy or VPN extension.",
					"The browser page and the address test can reach the internet by different paths.")
			}
		}
	}
}

func sameIP(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	return err1 == nil && err2 == nil && x == y
}
