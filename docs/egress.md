# Egress rules

Sluice runs one gvproxy per sandbox. The agent's `egress` entries become
the `outboundAllow` list of the generated configuration; with an active
list, gvproxy denies everything else: unknown names get NXDOMAIN, and
only TLS on port 443 with a matching SNI is let through (the #687
outbound filter).

## Entries

| Entry | Meaning |
|---|---|
| `api.anthropic.com` | exactly that name, on 443 with a matching SNI |
| `*.example.com` | any subdomain of `example.com`, not the apex |
| no entries, or `*` | the filter is **off**: the agent has unrestricted egress |

`*` must be the only entry; combining it with others is refused, because
silently disabling the filter would be surprising.

Entries are validated as DNS names (ASCII, labels 1–63 bytes, no leading
or trailing `-`, no IP literals, at least one dot), normalized to lower
case, and then escaped and anchored:

```
api.anthropic.com  ->  ^api\.anthropic\.com$
*.example.com      ->  ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+example\.com$
```

The anchors and the escaped dots are the point. An unanchored
`api.anthropic.com` would also match `api.anthropic.com.evil.net`, and an
unescaped `.` would match any character. Sluice never hands a user string
to gvproxy as a regex.

## Limits

- **HTTPS on 443 only.** Git over SSH, plain HTTP mirrors and other ports
  are blocked. Package managers that use HTTPS work; `git@github.com:`
  remotes do not. This is documented rather than worked around.
- **The allowlist bounds where data can go, not what an allowed endpoint
  receives.** The model API is on the list by definition.
- **No host loopback, LAN or other sandboxes.** The generated config has
  an empty NAT table and no gateway virtual IPs, and libkrun's TSI is
  off, so gvproxy is the VM's only network path. These are e2e
  assertions once the VMM exists.
- **Stock gvproxy cannot express an empty NAT table**: it replaces an
  empty map with a host-loopback default. Sluice needs the #687 build (or
  the change requested in review) that honors an explicit empty table.
  The supervisor verifies the filter endpoint before starting a VM; the
  loopback reachability test is part of the e2e suite.

## Generated configuration

```yaml
log-level: "info"
services: "unix:///.../gvproxy-services.sock"
interfaces:
  qemu: "unix:///.../gvproxy.sock"
stack:
  mtu: 65536
  nat: {}
  gatewayVirtualIPs: []
  outboundAllow:
    - "^api\.anthropic\.com$"
```

`outboundAllow` is omitted entirely when the policy is disabled.
