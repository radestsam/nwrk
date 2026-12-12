package leak

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Expectation is one --expect-egress value.
type Expectation struct {
	Kind  string // "ip", "asn" or "country"
	Value string
}

var (
	asnValue     = regexp.MustCompile(`(?i)^AS\d+$`)
	countryValue = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

// ParseExpectations parses values such as ip:1.2.3.4, asn:AS13335 and
// country:DE.
func ParseExpectations(values []string) ([]Expectation, error) {
	var out []Expectation
	for _, v := range values {
		kind, val, ok := strings.Cut(v, ":")
		if !ok || val == "" {
			return nil, fmt.Errorf("invalid --expect-egress %q (use ip:ADDRESS, asn:ASN or country:CC)", v)
		}
		switch strings.ToLower(kind) {
		case "ip":
			a, err := netip.ParseAddr(val)
			if err != nil {
				return nil, fmt.Errorf("invalid --expect-egress %q: not an IP address", v)
			}
			out = append(out, Expectation{"ip", a.String()})
		case "asn":
			if !asnValue.MatchString(val) {
				return nil, fmt.Errorf("invalid --expect-egress %q: use a value such as AS13335", v)
			}
			out = append(out, Expectation{"asn", strings.ToUpper(val)})
		case "country":
			if !countryValue.MatchString(val) {
				return nil, fmt.Errorf("invalid --expect-egress %q: use a two-letter country code such as DE", v)
			}
			out = append(out, Expectation{"country", strings.ToUpper(val)})
		default:
			return nil, fmt.Errorf("invalid --expect-egress %q (use ip:ADDRESS, asn:ASN or country:CC)", v)
		}
	}
	return out, nil
}

// matchAny reports whether any expectation matches the observation.
func matchAny(exp []Expectation, ip, asn, country string) bool {
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = a.String()
	}
	for _, e := range exp {
		switch e.Kind {
		case "ip":
			if ip == e.Value {
				return true
			}
		case "asn":
			if strings.EqualFold(asn, e.Value) {
				return true
			}
		case "country":
			if strings.EqualFold(country, e.Value) {
				return true
			}
		}
	}
	return false
}
