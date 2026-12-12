package leak

import (
	"fmt"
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
)

// RuleIDs lists every rule of this package, for documentation checks.
var RuleIDs = []string{
	RuleEgressFamilyMismatch,
	RuleEgressOutsideTunnel,
	RuleEgressExpectationMismatch,
	RuleDNSResolverASNDiffers,
	RuleDNSExpectationMismatch,
	RuleDNSNotObserved,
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
func Evaluate(egress []Egress, dns *DNS, exp []Expectation) []domain.Finding {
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
