package reporting

import (
	"fmt"
	"strings"

	"github.com/radestsam/nwrk/internal/leak"
	"github.com/radestsam/nwrk/internal/output"
)

// Leak writes the human report of nw security leak.
func Leak(r *output.Renderer, rep *leak.Report, quiet bool) {
	w := r.Out
	if !quiet {
		fmt.Fprintf(w, "%s\n\n", r.Bold("nw security leak"))
		for _, e := range rep.Egress {
			fmt.Fprintf(w, "%-5s  %s\n", famLabel(e.Family), egressLine(r, e))
		}
		if d := rep.DNS; d != nil {
			if len(rep.Egress) > 0 {
				fmt.Fprintln(w)
			}
			switch d.Status {
			case "observed":
				fmt.Fprintf(w, "DNS    %d resolver(s) seen by %s\n", len(d.Resolvers), d.Provider)
				for _, x := range d.Resolvers {
					fmt.Fprintf(w, "       %s\n", strings.Join(nonEmpty(x.IP, x.ASN, x.Org, x.Country), "  "))
				}
				if d.ECS != "" {
					fmt.Fprintf(w, "       EDNS client subnet %s\n", d.ECS)
				}
			case "not_observed":
				fmt.Fprintf(w, "DNS    %s saw no resolver\n", d.Provider)
			default:
				fmt.Fprintf(w, "DNS    %s %s\n", r.Red("unreachable"), d.Error)
			}
		}
		if x := rep.WebRTC; x != nil {
			fmt.Fprintln(w)
			if x.Status != leak.WebRTCCompleted {
				fmt.Fprintf(w, "WebRTC  the browser did not answer\n")
			} else {
				fmt.Fprintf(w, "WebRTC  %d candidate(s), STUN %s\n", len(x.Candidates), x.STUN)
				for _, c := range x.Candidates {
					ip := c.IP
					if c.MDNS {
						ip += " (hidden by the browser)"
					}
					fmt.Fprintf(w, "        %-6s %s\n", c.Type, ip)
				}
			}
		}
		fmt.Fprintln(w)
	}
	for _, f := range rep.Findings {
		if quiet && !f.Severity.Actionable() {
			continue
		}
		fmt.Fprintf(w, "%s %s\n  %s\n", severityBadge(r, f.Severity), f.Code, f.Summary)
		for _, c := range f.Caveats {
			fmt.Fprintf(w, "  %s\n", r.Dim("Can be wrong when: "+c))
		}
	}
	if !quiet {
		if len(rep.Findings) == 0 {
			fmt.Fprintln(w, "No finding. This shows what was observed, not that nothing leaks.")
		}
	}
}

func famLabel(f leak.Family) string {
	if f == leak.IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

func egressLine(r *output.Renderer, e leak.Egress) string {
	switch e.Status {
	case leak.StatusNotRoutable:
		return r.Dim("not routable")
	case leak.StatusUnreachable:
		return r.Red("provider unreachable") + " " + e.Error
	}
	s := strings.Join(nonEmpty(e.IP, e.ASN, e.Org, e.Country), "  ")
	if e.Interface != "" {
		s += "  via " + e.Interface
		if e.TunnelLikely {
			s += " (tunnel likely)"
		}
	}
	return s
}

func nonEmpty(v ...string) []string {
	var out []string
	for _, s := range v {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
