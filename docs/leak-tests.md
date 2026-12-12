---
title: Leak Tests
description: What nw security leak shows about your public address and DNS resolvers when a VPN or proxy is in use.
weight: 12
---

`nw security leak` shows what your network exposes when you use a VPN or proxy: the public IP address for IPv4 and for IPv6, the DNS resolvers that reach an authoritative server, and the addresses that your browser exposes through WebRTC. It reports observations. A finding says a leak is suspected only when nw detects a likely tunnel, or when you tell nw what you expect.

```sh
nw security leak
nw security leak ip --expect-egress country:DE
nw security leak dns --dns-provider bashws
nw security leak webrtc
nw security leak --dry-run
```

## What the tests do

**IP test.** nw asks `ifconfig.co` for your public address once over IPv4 and once over IPv6. A family without a route is "not routable". It is not an error. For each family, nw also asks the operating system which interface carries the traffic to the provider. An interface name such as `utun`, `tun`, `wg`, `ppp` or `ipsec` (on Windows, an adapter described as WireGuard, TAP or Wintun) counts as a likely tunnel. This is a hint, not proof.

**DNS test.** nw looks up random names through the resolver that your applications use, not through its own DNS client. A and AAAA lookups are separate. Then the provider tells nw which resolvers asked for those names. The default provider is `ipleak.net`. `--dns-provider bashws` uses `bash.ws`. nw then asks `ifconfig.co` for the network and country of each resolver.

**WebRTC test.** `nw security leak webrtc` serves one small page on `127.0.0.1`, with a random token in the address, and opens it in your default browser. The page asks the browser for its WebRTC candidates, sends them to nw once, and shows "Return to the terminal". nw waits up to 30 seconds. The page loads nothing from the internet, and a strict content security policy limits it to itself. Your browser contacts the STUN server, which sees your public address. nw reports `.local` (mDNS) host candidates as hidden by the browser, which is the good result. The test also runs the IP test, to compare the public address that WebRTC shows with the address that HTTP shows.

With no argument, nw runs the IP and DNS tests only. The WebRTC test runs when you name it, because it opens your browser.

## Options

| Option | Does |
|---|---|
| `ip`, `dns` or `webrtc` | Run one test. With no argument, nw runs `ip` and `dns`. |
| `--expect-egress <value>` | Say what you expect: `ip:1.2.3.4`, `asn:AS13335` or `country:DE`. Repeat the option for more values. Any match passes. |
| `--dns-provider` | `ipleak` (default) or `bashws`. |
| `--stun` | STUN server for the WebRTC test: `google` (default, `stun.l.google.com:19302`) or `cloudflare` (`stun.cloudflare.com:3478`, which can be blocked in Iran). |
| `--no-open` | Print the page URL and do not open the browser. nw also prints it when the browser cannot start. |
| `--dry-run` | Print the plan and the hosts. Contact nothing. |

The setting `leak.provider` in the config file (and `NW_LEAK_PROVIDER`) selects the services. The only value today is `public`, which means the third-party services above.

## Privacy

These services see your real public address and the resolvers you use. Their retention is outside the control of nw. Before the first request, nw prints the hosts it contacts on standard error, and the JSON report lists them in `providers`. See [Privacy](../privacy/). Results stay on this machine. They are never part of `nw community contribute`, and nw does not upload or store them.

## Exit status

`0` no warning or error finding. `1` a warning or error finding. `2` a test could not run (for example, the provider is unreachable) or a usage error. `130` interrupted.

## Reading the result

- A report with no finding shows what was observed. It does not prove that nothing leaks.
- If the DNS provider saw no resolver, nw reports `DNS_RESOLVER_NOT_OBSERVED`. A VPN client with fake-IP DNS answers locally, so the lookups never leave the machine. Treat this as "no result".
- A WebRTC result describes the one browser that opened the page. Other browsers and profiles can differ.
- The third-party services have no stable contract and can change without notice. They can also be blocked on some networks. If a provider is unreachable, nw says so and exits with `2`.

The rules are in [Findings](../findings/#findings-of-nw-security-leak). The JSON report is described in [Report schema](../report-schema/#leak-report).
