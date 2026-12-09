---
name: homelab-service-ingress
description: Registers and validates services behind Agent Homelab Traefik ingress, including direct or bastion-relayed HTTPS and Authelia protection. Use when asked to expose, publish, route, protect, update, or remove a homelab service.
license: Apache-2.0
---

# Homelab Service Ingress

The service inventory is the authority. Route reachability and application proxy correctness are separate gates.

## Reference files

| File | Read when |
|---|---|
| [references/application-proxy-checks.md](references/application-proxy-checks.md) | Validating an application after Traefik begins routing it |
| [references/hand-maintained-bastion-edge.md](references/hand-maintained-bastion-edge.md) | A tunnel-edge route still fails after its files are in place: layer probes, container-to-host firewall, DNS without `cert.pem` |

## Workflow

Copy and track:

- [ ] Confirm the raw upstream responds on a reload-stable port.
- [ ] Locate the service runtime file that pins the port.
- [ ] Upsert the inventory with node, port, `port_source`, local host, public host, edge node, and auth policy.
- [ ] Validate the entire inventory.
- [ ] Render and inspect origin, edge, and Authelia output.
- [ ] On a Cloudflare Tunnel edge (`edge.mode: tunnel`), give a loopback upstream a `bridge` port and pick a tunnel `entrypoint`; check that `probes.json` includes the forged-forwarded-host probe for every protected host, and that `agent-homelab verify` passes it after install.
- [ ] Run node plans and dry-runs before apply.
- [ ] Apply the service host before the edge gateway in relay mode.
- [ ] Probe the origin with the public Host header.
- [ ] Verify public TLS and expected unauthenticated behavior.
- [ ] Check application redirects, cookies, callbacks, assets, WebSockets, and raw-port leakage.

Use `scripts/upsert-service.sh` for the common local-plus-public protected route. Use the CLI directly for other shapes.

## Validation loop

If routing fails, classify the failing layer before editing: raw upstream, origin router, relay reachability, edge router, authentication, or application canonical URL behavior.

## Gotchas

- Do not register an ephemeral development port unless it is intentionally pinned and declared with `allow_ephemeral_port`.
- A public `404` usually means the edge router or Host rule is absent; `502` usually means origin reachability failed.
- An unauthenticated `200` on a protected service means the auth boundary is missing.
- Fix absolute raw-port URLs in the application, not by hiding them with unrelated shared proxy rewrites.
- Update inventory and rerender; do not hand-edit installed generated YAML.
- A containerized Traefik may reach host bridge ports only through per-port firewall allows. Probe from inside the container before suspecting the router.

## Related skills

- Use `homelab-maintenance` for recurring drift and health checks.
- Use `homelab-troubleshooter` for layered diagnosis.

## Dedicated tailnet routes

On a tunnel edge, set the service's `public.exposure` to `tailnet` and select
a dedicated `public.entrypoint` whose `tailnet_https_port` is unique. Render
publishes that Traefik listener on loopback and generates a Tailscale Serve
target. Cloudflared omits that service. Leave `exposure` unset to retain the
existing schema-version-1 public behavior.

Use `public.auth_host_pin` for the exact authority the backend expects, for
example `view.example.invalid:9443`. The router matches the bare hostname.
The pin sets upstream `Host` and `X-Forwarded-Host`. Authelia policy remains
hostname-based. The backend receives `Origin` unchanged and owns its checks.

For an Authelia-protected route that sends credentials to the upstream, map
each `public.private_headers` name
to an object with a `secret_file` absolute path in private inventory. The
shared render contains the middleware name and never reads the referenced
file. In the private deployment step, run
`agent_homelab.private_headers.write_private_header_overlay` as the Traefik
UID. Pass a mapping of header names to the corresponding file paths and the
installed watched path `traefik/dynamic/zz-private-<service>.yml`. The writer
requires owner-only regular input files and atomically publishes a mode-0600
overlay. Supply all values before enabling the route. A missing input fails
the private step, and an absent overlay leaves the dependent router without
its required middleware.

Keep the overlay outside shared renders, archives, and Git. Deployment
preserves installed overlays across updates and rollback, excludes them from
drift digests and backups, and rejects the reserved filenames in shared
renders. Serialize overlay writes with deployment. Keep Traefik debug
logging and request-header logging disabled. Traefik's authenticated API can
expose loaded header values to signed-in administrators. Validation rejects
a dashboard/API router without Authelia forward-auth on a node using these
headers. At rollout, verify the active dashboard's authentication and
Traefik's access to the mode-0600 file before enabling the route.
