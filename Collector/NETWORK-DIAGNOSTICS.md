# Network diagnostics design — v0.1
Status: proposed for implementation and testing; not executable.
## Scope
Windows PowerShell and macOS native utilities; standalone audit and opt-in seven-day collector. Read-only by default. No automatic network changes or uploads.
## Diagnostic sequence
1. Enumerate interfaces, link state, speed, MAC, Wi-Fi signal where available; identify active routes, VPNs and multiple adapters.
2. Collect IPv4/IPv6 addresses, prefixes, address origin (DHCP/manual/SLAAC/unknown), DHCP lease/server where available, configured DNS and default routes. Classify IPv4 APIPA 169.254/16, RFC1918 private, shared 100.64/10, loopback, other special-use and globally routable; IPv6 link-local fe80::/10, ULA fc00::/7, loopback and global. Address scope and assignment method are independent. Shared address alone does not prove CGNAT.
3. Test gateway reachability, then configurable external IP reachability, DNS resolution and HTTPS connectivity with bounded timeouts. ICMP failure alone is not proof of outage. Distinguish IPv4/IPv6, proxy/VPN/captive portal and inconclusive results. External public IP lookup is opt-in and discloses IP to the selected provider.
4. Report duplicate address evidence from OS state/events; do not claim absence of duplicates from a single probe.
## Native sources
Windows: Get-NetAdapter, Get-NetIPAddress, Get-NetIPInterface, Get-NetIPConfiguration, Get-NetRoute, Get-DnsClientServerAddress, Get-CimInstance Win32_NetworkAdapterConfiguration, Resolve-DnsName, Test-NetConnection, relevant network event logs.
macOS: ifconfig, route, scutil --dns, networksetup, ipconfig getpacket, netstat, ping, dig, curl, unified logs; availability and permissions vary.
## Continuous collection
Opt-in, 60-second target cadence, rolling seven-day local history. Record UTC timestamps, interface/route changes, DHCP lease changes, gateway/external latency and loss (sample counts), DNS latency/failure, HTTPS outcome, Wi-Fi signal where available, adapter errors and observed disconnect/reconnect duration. Distinguish sleep/offline collection gaps from observed outages. Bound probes, avoid overlapping runs, use configurable destinations; no external probes without user approval. Correlate with performance and application failure timestamps, not assume causation.
## Reports
Consumer: Great/Good/Not Good/Bad or Unknown, plain-English evidence and recommended next step. Technical: per-interface configuration, probe targets/results, timestamps, error details, coverage and limitations. Never expose credentials. Guided fixes and rollback are separate future work.
## Acceptance tests
On authorized Windows and macOS test devices: normal DHCP; static address; APIPA fixture; IPv6-only; disconnected adapter; missing gateway; DNS failure with working IP connectivity; blocked ICMP with working HTTPS; upstream outage; captive portal; VPN/multiple routes; shared address classification; permission failure; duplicate address evidence fixture; Wi-Fi unavailable; sleep/resume; retention and sampling gaps; opt-out of external probes. Verify no configuration changes, no uploads, and accurate Unknown status. Use fixtures or isolated lab for disruptive scenarios. Compare native OS tools and reports. Native execution required before release.
