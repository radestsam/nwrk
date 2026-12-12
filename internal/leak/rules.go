package leak

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/radestsam/nwrk/internal/domain"
)

// Rule IDs of the leak layer.
const (
	RuleEgressFamilyMismatch      = "EGRESS_FAMILY_MISMATCH"
	RuleEgressOutsideTunnel       = "EGRESS_OUTSIDE_TUNNEL"
	RuleEgressExpectationMismatch = "EGRESS_EXPECTATION_MISMATCH"
	RuleDNSResolverASNDiffers     = "DNS_RESOLVER_ASN_DIFFERS"
	RuleDNSExpectationMismatch    = "DNS_RESOLVER_EXPECTATION_MISMATCH"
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
	RuleDNSExpectationMismatch,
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
	var out []domain.Finding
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
			fmt.Sprintf("IPv4 leaves through %s (%s) and IPv6 leaves through %s (%s).", who(v4), v4.Country, who(v6), v6.Country),
			"Some networks use different providers for IPv4 and IPv6 on purpose.",
			"A dual-stack VPN can give each family a different exit.")
	}

	if v4 != nil && v6 != nil && v4.TunnelLikely != v6.TunnelLikely {
		t, p := v4, v6
		if v6.TunnelLikely {
			t, p = v6, v4
		}
		add(RuleEgressOutsideTunnel, domain.SeverityWarning,
			fmt.Sprintf("%s traffic goes through the likely tunnel %s, and %s traffic goes through %s.", fam(t.Family), t.Interface, fam(p.Family), p.Interface),
			"Interface names are a hint. A name such as utun or tun can belong to something that is not your VPN.",
			"Some VPN clients leave one family outside the tunnel on purpose (split tunneling).")
	}

	if len(exp) > 0 {
		for _, e := range egress {
			if e.Status != StatusOK {
				continue
			}
			if !matchAny(exp, e.IP, e.ASN, e.Country) {
				add(RuleEgressExpectationMismatch, domain.SeverityError,
					fmt.Sprintf("The %s address %s (%s, %s) does not match --expect-egress.", fam(e.Family), e.IP, orDash(e.ASN), orDash(e.Country)),
					"The provider's database can be out of date for an address range.")
			}
		}
	}

	if dns != nil {
		switch dns.Status {
		case "not_observed":
			add(RuleDNSNotObserved, domain.SeverityInfo,
				fmt.Sprintf("%s saw no DNS resolver. This is not a result: nw cannot say whether DNS leaks.", dns.Provider),
				"A VPN client with fake-IP DNS answers locally, so the lookups never leave this machine.",
				"A cache can answer the lookups.",
				"A network can filter the test names.")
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
						fmt.Sprintf("DNS resolvers %s belong to a different network than the egress address (%s).", strings.Join(others, ", "), egressASN),
						"An ISP resolver is normal when the VPN does not carry DNS, and this is the leak that the test looks for.",
						"A VPN can use a resolver from another operator on purpose.")
				}
			}
			if len(exp) > 0 {
				for _, r := range dns.Resolvers {
					if !matchAny(exp, r.IP, r.ASN, r.Country) {
						add(RuleDNSExpectationMismatch, domain.SeverityError,
							fmt.Sprintf("DNS resolver %s (%s, %s) does not match --expect-egress.", r.IP, orDash(r.ASN), orDash(r.Country)),
							"A public resolver used through the tunnel has its own country and ASN, so an expectation about the egress network can fail for a good setup.")
					}
				}
			}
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
			"The browser did not answer in time, so nw has no WebRTC result.",
			"The browser may not have opened, or it blocks WebRTC.",
			"A browser extension can stop the page from running.")
		return
	}
	var local []string
	for _, c := range rtc.Candidates {
		if c.Type == "host" && !c.MDNS && isLocalAddress(c.IP) {
			local = append(local, c.IP)
		}
	}
	if len(local) > 0 {
		add(RuleWebRTCLocalExposed, domain.SeverityWarning,
			fmt.Sprintf("The browser exposes local addresses through WebRTC: %s.", strings.Join(local, ", ")),
			"Any web page can read these addresses. A VPN does not hide them. This can matter when your local network is sensitive.",
			"Some browsers hide local addresses behind a .local name by default. Those are not reported here.")
	}
	for _, c := range rtc.Candidates {
		if c.Type != "srflx" || c.Family == "" {
			continue
		}
		for _, e := range egress {
			if string(e.Family) == c.Family && e.Status == StatusOK && e.IP != "" && !sameIP(e.IP, c.IP) {
				add(RuleWebRTCPublicDiffers, domain.SeverityError,
					fmt.Sprintf("WebRTC shows the %s address %s, and the HTTP test shows %s.", fam(e.Family), c.IP, e.IP),
					"A browser can use another route than nw, for example a browser proxy or a browser VPN extension.",
					"The STUN server can be reached over a different path than the HTTP provider.")
			}
		}
	}
}

func sameIP(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	return err1 == nil && err2 == nil && x == y
}
