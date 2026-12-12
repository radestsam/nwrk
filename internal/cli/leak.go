package cli

import (
	"fmt"
	"net"
	"strings"

	"github.com/spf13/cobra"

	"github.com/radestsam/nwrk/internal/buildinfo"
	"github.com/radestsam/nwrk/internal/exit"
	"github.com/radestsam/nwrk/internal/leak"
	"github.com/radestsam/nwrk/internal/output"
	"github.com/radestsam/nwrk/internal/reporting"
)

// leakSeams lets tests replace the third-party services and the host's
// route lookup. They are nil in the real program.
var leakSeams struct {
	ip     leak.IPProvider
	dns    map[string]leak.DNSProvider
	lookup leak.Lookuper
	routes leak.RouteLooker
	webrtc leak.WebRTCRunner
}

func newSecurityLeakCmd(a *app) *cobra.Command {
	var (
		expect      []string
		dryRun      bool
		dnsProvider string
		stunName    string
		noOpen      bool
	)
	cmd := &cobra.Command{
		Use:   "leak [ip|dns|webrtc]",
		Short: "Show the public address and DNS resolvers that the network exposes",
		Long: "Show what the network exposes when a VPN or proxy is in use: the public IP address for IPv4 and IPv6, and the DNS resolvers that reach an authoritative server. The webrtc test opens a page in your browser and shows the addresses that WebRTC exposes.\n" +
			"With no argument, nw runs the ip and dns tests. The webrtc test runs only when you name it, because it opens your browser; it also runs the ip test, to compare the addresses. nw reports observations. A finding says a leak is suspected only when a tunnel is likely or you declare what you expect with --expect-egress.\n\n" +
			"The tests contact third-party services and send your real address to them. nw prints the hosts on standard error before the first request, and --dry-run shows them without contacting anything. Results stay on this machine.\n\n" +
			"Exit status: 0 when no warning or error finding was made, 1 when there is one, 2 when a test could not run (for example the provider is unreachable) or on a usage error, 130 when interrupted.",
		Example:   "  nw security leak\n  nw security leak ip --expect-egress country:DE\n  nw security leak dns --dns-provider bashws\n  nw security leak --dry-run",
		Args:      cobra.MaximumNArgs(1),
		ValidArgs: []string{leak.TestIP, leak.TestDNS, leak.TestWebRTC},
	}
	cmd.Flags().StringArrayVar(&expect, "expect-egress", nil, "expected egress: ip:ADDRESS, asn:ASN or country:CC (repeatable; any match passes)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the plan and the hosts that nw would contact, and contact nothing")
	cmd.Flags().StringVar(&dnsProvider, "dns-provider", leak.DNSIpleak, "DNS test service: ipleak or bashws")
	cmd.Flags().StringVar(&stunName, "stun", "google", "STUN server for the webrtc test: google or cloudflare")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "print the URL of the webrtc page and do not open the browser")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		tests := []string{leak.TestIP, leak.TestDNS}
		if len(args) == 1 {
			switch args[0] {
			case leak.TestIP, leak.TestDNS:
				tests = []string{args[0]}
			case leak.TestWebRTC:
				tests = []string{leak.TestIP, leak.TestWebRTC}
			default:
				return exit.Usage(fmt.Errorf("unknown test %q (use ip, dns or webrtc)", args[0]))
			}
		}
		if !leak.ValidDNSProvider(dnsProvider) {
			return exit.Usage(fmt.Errorf("invalid --dns-provider %q (use ipleak or bashws)", dnsProvider))
		}
		stun, ok := leak.LookupSTUN(stunName)
		if !ok {
			return exit.Usage(fmt.Errorf("invalid --stun %q (use google or cloudflare)", stunName))
		}
		exp, err := leak.ParseExpectations(expect)
		if err != nil {
			return exit.Usage(err)
		}

		o := leak.Options{
			Tests:       tests,
			IP:          &leak.Ifconfig{Timeout: a.opts.timeout},
			Expect:      exp,
			ToolVersion: buildinfo.Get().Version,
			Lookup:      leakSeams.lookup,
			Routes:      leakSeams.routes,
		}
		if leakSeams.ip != nil {
			o.IP = leakSeams.ip
		}
		switch dnsProvider {
		case leak.DNSBashws:
			o.DNS = &leak.Bashws{Timeout: a.opts.timeout}
		default:
			o.DNS = &leak.Ipleak{Timeout: a.opts.timeout}
		}
		if p, ok := leakSeams.dns[dnsProvider]; ok {
			o.DNS = p
		}
		o.WebRTC = leak.BrowserRunner{Server: stun, NoOpen: noOpen, ShowURL: func(u string) {
			fmt.Fprintf(a.stderr, "Open this page in your browser within 30 seconds: %s\n", u)
		}}
		if leakSeams.webrtc != nil {
			o.WebRTC = leakSeams.webrtc
		}
		if o.Lookup == nil {
			o.Lookup = net.DefaultResolver
		}

		plan := leak.Plan(o)
		if dryRun {
			return a.emitLeakPlan(plan, tests)
		}
		fmt.Fprintf(a.stderr, "nw contacts these hosts and sends them your public address: %s\n", hostList(plan))

		rep, runErr := leak.Run(c.Context(), o)
		if err := c.Context().Err(); err != nil {
			return err
		}
		if a.out.Format == output.JSON {
			if err := a.out.JSON(rep); err != nil {
				return exit.Execution(err)
			}
		} else {
			reporting.Leak(a.out, rep, a.opts.quiet)
		}
		if runErr != nil {
			return exit.Execution(runErr)
		}
		if rep.Actionable() {
			return exit.ErrFindings
		}
		return nil
	}
	return cmd
}

func hostList(plan []leak.ProviderUse) string {
	seen := map[string]bool{}
	var hosts []string
	for _, p := range plan {
		if !seen[p.Host] {
			seen[p.Host] = true
			hosts = append(hosts, p.Host)
		}
	}
	return strings.Join(hosts, ", ")
}

func (a *app) emitLeakPlan(plan []leak.ProviderUse, tests []string) error {
	if a.out.Format == output.JSON {
		doc := map[string]any{
			"schema_version": SchemaVersion,
			"kind":           "leak_plan",
			"dry_run":        true,
			"tests":          tests,
			"providers":      plan,
		}
		if err := a.out.JSON(doc); err != nil {
			return exit.Execution(err)
		}
		return nil
	}
	fmt.Fprintf(a.out.Out, "nw security leak would run: %s\nIt would contact these hosts and send them your public address:\n", strings.Join(tests, ", "))
	for _, p := range plan {
		fmt.Fprintf(a.out.Out, "  %-14s %s\n", p.Host, p.Purpose)
	}
	fmt.Fprintln(a.out.Out, "\nDry run: nothing was contacted.")
	return nil
}
