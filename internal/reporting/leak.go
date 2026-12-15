package reporting

import (
	"fmt"
	"strings"

	"github.com/radestsam/nwrk/internal/domain"
	"github.com/radestsam/nwrk/internal/leak"
	"github.com/radestsam/nwrk/internal/output"
)

// Leak writes the human report of nw security leak.
//
// The output is for a normal user, not only for a network engineer. The
// answer comes first: one result line, then each finding in simple words.
// The measurements come after, with plain labels. Rule codes and the
// "info" notes are kept for --quiet and --output json.
func Leak(r *output.Renderer, rep *leak.Report, quiet bool) {
	w := r.Out
	if quiet {
		for _, f := range rep.Findings {
			if !f.Severity.Actionable() {
				continue
			}
			fmt.Fprintf(w, "%s  %s  %s\n", severityBadge(r, f.Severity), f.Code, f.Summary)
		}
		return
	}

	fmt.Fprintf(w, "%s\n\n", r.Bold("nw security leak"))

	var errs, warns, infos int
	for _, f := range rep.Findings {
		switch f.Severity {
		case domain.SeverityError:
			errs++
		case domain.SeverityWarning:
			warns++
		default:
			infos++
		}
	}
	fmt.Fprintln(w, answerLine(r, errs, warns, infos, failedTests(rep)))
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "  %s  %s\n", findingLabel(r, f.Severity), f.Summary)
		if f.Severity == domain.SeverityInfo || len(f.Caveats) == 0 {
			continue
		}
		fmt.Fprintf(w, "      %s %s\n", r.Dim("This can be wrong when:"), r.Dim(strings.Join(f.Caveats, " ")))
	}

	fmt.Fprintf(w, "\n%s\n", r.Bold("What nw saw"))
	for _, e := range rep.Egress {
		fmt.Fprintf(w, "  %-20s %s\n", "Your "+famLabel(e.Family)+" address", egressLine(r, e))
	}
	if d := rep.DNS; d != nil {
		fmt.Fprintf(w, "  %-20s %s\n", "Your DNS servers", dnsLine(r, d))
	}
	if x := rep.WebRTC; x != nil {
		fmt.Fprintf(w, "  %-20s %s\n", "Your browser", webrtcLine(r, x))
	}
}

// failedTests counts the tests that could not run because a provider was
// unreachable. nw exits 2 for them.
func failedTests(rep *leak.Report) int {
	n := 0
	for _, e := range rep.Egress {
		if e.Status == leak.StatusUnreachable {
			n++
		}
	}
	if rep.DNS != nil && rep.DNS.Status == leak.StatusUnreachable {
		n++
	}
	return n
}

func answerLine(r *output.Renderer, errs, warns, infos, failed int) string {
	if failed > 0 {
		s := "Result: " + strings.TrimSuffix(count(failed, "check"), "") + " could not run"
		if errs+warns > 0 {
			s += ", and nw found " + strings.Join(problemParts(errs, warns), " and ")
		}
		return r.Red(s + ".")
	}
	if errs+warns == 0 {
		if infos > 0 {
			return r.Yellow("Result: no problem found. " + noResult(infos) + ".")
		}
		return r.Green("Result: no problem found.")
	}
	parts := problemParts(errs, warns)
	if errs > 0 {
		return r.Red("Result: " + strings.Join(parts, " and ") + ".")
	}
	return r.Yellow("Result: " + strings.Join(parts, " and ") + ".")
}

func problemParts(errs, warns int) []string {
	var parts []string
	if errs > 0 {
		parts = append(parts, count(errs, "problem"))
	}
	if warns > 0 {
		parts = append(parts, count(warns, "warning"))
	}
	return parts
}

func noResult(n int) string {
	if n == 1 {
		return "1 test gave no result"
	}
	return fmt.Sprintf("%d tests gave no result", n)
}

func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func findingLabel(r *output.Renderer, sev domain.Severity) string {
	switch sev {
	case domain.SeverityError:
		return r.Red("Problem")
	case domain.SeverityWarning:
		return r.Yellow("Warning")
	}
	return r.Dim("Note   ")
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
		return r.Dim("none (this computer has no " + famLabel(e.Family) + " connection)")
	case leak.StatusUnreachable:
		return r.Red("could not be checked") + r.Dim(" ("+e.Error+")")
	}
	var parts []string
	parts = append(parts, e.IP)
	if loc := place(e.Org, e.ASN, e.Country); loc != "" {
		parts = append(parts, loc)
	}
	s := strings.Join(parts, ", ")
	if e.Interface != "" {
		s += ", network " + e.Interface
		if e.TunnelLikely {
			s += " (looks like a VPN)"
		}
	}
	return s
}

func dnsLine(r *output.Renderer, d *leak.DNS) string {
	switch d.Status {
	case "observed":
		var rs []string
		for _, x := range d.Resolvers {
			s := x.IP
			if loc := place(x.Org, x.ASN, x.Country); loc != "" {
				s += " (" + loc + ")"
			}
			rs = append(rs, s)
		}
		label := "seen by " + d.Provider
		if len(d.Resolvers) == 1 {
			label = "1 server, " + label
		} else {
			label = fmt.Sprintf("%d servers, %s", len(d.Resolvers), label)
		}
		return strings.Join(rs, "; ") + "  " + r.Dim("("+label+")")
	case "not_observed":
		return r.Dim("no DNS server seen by " + d.Provider + " (this test gave no result)")
	}
	return r.Red("could not be checked") + r.Dim(" ("+d.Error+")")
}

func webrtcLine(r *output.Renderer, x *leak.WebRTC) string {
	if x.Status != leak.WebRTCCompleted {
		return r.Dim("the browser did not answer in time (this test gave no result)")
	}
	if len(x.Candidates) == 0 {
		return "no address shared, checked with " + x.STUN
	}
	var cs []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			cs = append(cs, s)
		}
	}
	for _, c := range x.Candidates {
		if c.MDNS {
			add("local address hidden by the browser")
			continue
		}
		kind := "address"
		switch c.Type {
		case "host":
			kind = "local address"
		case "srflx":
			kind = "public address"
		}
		add(kind + " " + c.IP)
	}
	return strings.Join(cs, "; ") + "  " + r.Dim("(shared by WebRTC, checked with "+x.STUN+")")
}

// place formats the network owner, its ID and the country in simple words.
func place(org, asn, country string) string {
	var parts []string
	if org != "" {
		parts = append(parts, org)
	}
	if asn != "" {
		parts = append(parts, asn)
	}
	if country != "" {
		parts = append(parts, country)
	}
	return strings.Join(parts, ", ")
}
