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

## Runtime changes

`sluice egress add|rm|ls <name> [<domain>]` inspects or changes the
sandbox's allowlist through gvproxy's REST API on
`gvproxy-services.sock`. The supervisor owns that socket, so the CLI
sends an RPC and never dials gvproxy itself. `remove` and `list` are
accepted as aliases for `rm` and `ls`.

```sh
sluice egress ls demo
sluice egress add demo registry.npmjs.org
sluice egress rm demo registry.npmjs.org
```

- **Runtime entries are plain names.** The API has no wildcard or regex
  form: adding `example.com` allows `example.com` and all its subdomains.
  A `*.` prefix is refused with a hint to drop it. `*` (which would turn
  the filter off) stays a config decision in the agent's `egress` list,
  because a one-off command should not silently open the sandbox.
- **Additions last until the sandbox stops.** The generated config from
  the agent's `egress` list is what `start` applies again.
- **Config entries cannot be removed at runtime.** gvproxy only removes
  dynamic entries, so `rm` of a domain that only appears in
  `outboundAllow` comes back as "not found in dynamic allowlist"; `ls`
  shows the two sources separately:

  ```
  egress filtering: enforced
    runtime: registry.npmjs.org
    config:  ^api\.anthropic\.com$
  ```
- **Runtime changes require an active policy and a live VM.** An empty
  `egress` list or `*` leaves filtering off, and `add`/`rm` are refused:
  turning enforcement on or off is the agent's `egress` decision, so it
  takes a config change and a restart. Mutations also require the VM to
  be `starting` or `running`; after a power-off or a crash the supervisor
  and its gvproxy are still alive, but a runtime entry would change
  nothing. `ls` stays available either way. An active policy always has
  at least one config entry, and config entries cannot be removed at
  runtime, so `rm` can never empty the allowlist or turn enforcement off.

At startup the supervisor probes `GET /services/filter/allowlist` before
it starts the VM whenever the policy has entries. A gvproxy that lacks
the #687 API answers 404, and the supervisor refuses to boot rather than
run an agent with the filter silently missing.

## The guest network

The guest brings up its virtio-net interface itself. The libkrunfw kernel
is built without `CONFIG_IP_PNP`, so `ip=dhcp` does nothing, and the guest
has no init system to run a DHCP client. gvproxy's virtual network is
fixed, so `sluice-guest` assigns **192.168.127.2/24**, routes through
**192.168.127.1**, and writes `nameserver 192.168.127.1` to
`/etc/resolv.conf` before it starts the agent. Those are the values
gvproxy's DHCP server would hand out.

## Limits

- **HTTPS on 443 only.** Git over SSH, plain HTTP mirrors and other ports
  are blocked. Package managers that use HTTPS work; `git@github.com:`
  remotes do not. This is documented rather than worked around.
- **The allowlist bounds where data can go, not what an allowed endpoint
  receives.** The model API is on the list by definition.
- **No host loopback, LAN or other sandboxes.** The generated config has
  an empty NAT table and no gateway virtual IPs, and libkrun's TSI is
  off, so gvproxy is the VM's only network path. These are e2e
  assertions against a booted VM.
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
