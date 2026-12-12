---
title: Leak Tests
description: What nw security leak shows about your public address and DNS resolvers when a VPN or proxy is in use.
weight: 12
---

`nw security leak` shows what your network exposes when you use a VPN or proxy: the public IP address for IPv4 and for IPv6, and the DNS resolvers that reach an authoritative server. It reports observations. A finding says a leak is suspected only when nw detects a likely tunnel, or when you tell nw what you expect.

```sh
nw security leak
nw security leak ip --expect-egress country:DE
nw security leak dns --dns-provider bashws
nw security leak --dry-run
```

## What the tests do

**IP test.** nw asks `ifconfig.co` for your public address once over IPv4 and once over IPv6. A family without a route is "not routable". It is not an error. For each family, nw also asks the operating system which interface carries the traffic to the provider. An interface name such as `utun`, `tun`, `wg`, `ppp` or `ipsec` (on Windows, an adapter described as WireGuard, TAP or Wintun) counts as a likely tunnel. This is a hint, not proof.

**DNS test.** nw looks up random names through the resolver that your applications use, not through its own DNS client. A and AAAA lookups are separate. Then the provider tells nw which resolvers asked for those names. The default provider is `ipleak.net`. `--dns-provider bashws` uses `bash.ws`. nw then asks `ifconfig.co` for the network and country of each resolver.

## Options

| Option | Does |
|---|---|
| `ip` or `dns` | Run one test. With no argument, nw runs both. |
| `--expect-egress <value>` | Say what you expect: `ip:1.2.3.4`, `asn:AS13335` or `country:DE`. Repeat the option for more values. Any match passes. |
| `--dns-provider` | `ipleak` (default) or `bashws`. |
| `--dry-run` | Print the plan and the hosts. Contact nothing. |

The setting `leak.provider` in the config file (and `NW_LEAK_PROVIDER`) selects the services. The only value today is `public`, which means the third-party services above.

## Privacy

These services see your real public address and the resolvers you use. Their retention is outside the control of nw. Before the first request, nw prints the hosts it contacts on standard error, and the JSON report lists them in `providers`. See [Privacy](../privacy/). Results stay on this machine. They are never part of `nw community contribute`, and nw does not upload or store them.

## Exit status

`0` no warning or error finding. `1` a warning or error finding. `2` a test could not run (for example, the provider is unreachable) or a usage error. `130` interrupted.

## Reading the result

- A report with no finding shows what was observed. It does not prove that nothing leaks.
- If the DNS provider saw no resolver, nw reports `DNS_RESOLVER_NOT_OBSERVED`. A VPN client with fake-IP DNS answers locally, so the lookups never leave the machine. Treat this as "no result".
- The third-party services have no stable contract and can change without notice. They can also be blocked on some networks. If a provider is unreachable, nw says so and exits with `2`.

The rules are in [Findings](../findings/#findings-of-nw-security-leak). The JSON report is described in [Report schema](../report-schema/#leak-report).
