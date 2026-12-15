# Endpoint Isolation — Design Only (Not Implemented)

**Status: unsupported.** No `isolate_endpoint` / `release_endpoint` command
exists; the console offers no isolation control and the engine returns
`unsupported` for any such request. It was not implemented because it could
not be tested safely: it changes host firewall policy, and development tests
run on the primary workstation, where isolation and global firewall changes
are prohibited.

## Proposed design

- **Mechanism**: Windows Filtering Platform (WFP) via a dedicated dynamic
  sublayer owned by the agent, not netsh / global Windows Firewall rules —
  filters are scoped, removable as a set and vanish if the session is lost
  (dynamic session) or are persisted only with an explicit flag.
- **Allow list (always)**: the manager API host(s) on 443, DNS to configured
  resolvers, DHCP, loopback, and an optional admin-defined list (e.g. EDR,
  domain controllers).
- **Block**: all other inbound and outbound IPv4 / IPv6.
- **Verification**: enumerate the sublayer's filters after applying, then
  probe a known-blocked address and the manager; report `partially_succeeded`
  if any probe disagrees.
- **Fail-safe release**: automatic release after a maximum duration unless
  renewed by the manager; local release with the uninstall token / admin
  credential; release on agent uninstall. Release removes the sublayer only.
- **Remote command**: `isolate_endpoint` (confirmation = hostname,
  expiry ≤ 15 min, reason required, super_admin only) and
  `release_endpoint`; same integrity, replay and lifecycle rules as other
  enforcement commands.
- **Risks**: lockout if the manager address changes (mitigated by
  auto-release), conflicts with third-party WFP filters, VPN adapters.

## Prerequisites before implementation

A disposable VM with snapshot, console access independent of the network,
and a test manager; never the development workstation.
