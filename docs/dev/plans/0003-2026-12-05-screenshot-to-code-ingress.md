# Screenshot-to-code on a protected origin

**State:** PLANNED

## Current state and scope

The audited input is `abi/screenshot-to-code` at `f2e5bbdd1dd5d93c259548d9bccf54e2a5f06a30`. Upstream Compose exposes the UI and API host ports without a loopback bind. The frontend Dockerfile asks for a missing Yarn lockfile. The audited frontend supplies `pnpm-lock.yaml` and pins pnpm in `package.json`. The backend app supplies no account authentication. [Upstream source](https://github.com/abi/screenshot-to-code/tree/f2e5bbdd1dd5d93c259548d9bccf54e2a5f06a30)

This draft supplies a [Compose topology](../../../recipes/services/screenshot-to-code/compose.example.yaml) and [tunnel inventory fixture](../../../recipes/services/screenshot-to-code/inventory.example.yaml). They use reserved example values and image placeholders. Production image builds, gateway implementation, host install, public hostname, edge changes and paid providers require their own qualification and release.

## Service plan

- Build the production frontend from the audited pnpm lockfile with its declared pnpm version and a frozen install. Serve the static build from a dedicated unprivileged gateway listening on container port 8080. Review and pin both image digests. Exclude local settings, credentials and unreviewed files from build contexts. Use no provider build arguments, environment keys, host mounts or Docker socket.
- Keep the backend on the stack's internal network. Its HTTP listener is port 7001 and has no host publish. Publish only the gateway as `127.0.0.1:18731:8080`. Keep browser HTTP and WebSocket URLs same-origin. Route the reviewed API paths and `/generate-code` inside the gateway to the backend, preserving WebSocket upgrades. Return a refusal for other backend paths.
- Keep URL screenshot, evaluation and administrative endpoints out of the initial proxy allowlist. Qualify which endpoints the small pilot needs, verify WebSocket origin enforcement, and keep backend egress closed for the uncredentialed qualification. Any later provider access needs separately approved egress, runtime-only secret custody, and explicit money and Send scope. Keep credentials out of the browser build and generated content.
- Use the private inventory at release time to route one host through the existing Traefik apps entrypoint. The generated bridge uses a Docker gateway address and candidate port 18741 to reach the loopback publication. Limit bridge reachability to Traefik's network, and keep the raw gateway route off LAN and WAN. The example requires Authelia `two_factor` and the renderer's host-pin and identity-stripping chain. Recheck ports and topology before any live release.

## Acceptance and recovery

- Offline draft gate. Validate the sample Compose, validate and render the example inventory, and inspect the protected Traefik router, default-deny Authelia fragment, bridge destination, and forged-forwarded-host probe. Render twice for deterministic output.
- Future release gate. The reviewed gateway build must serve assets without Vite's development server, preserve same-origin HTTP and the authorized WebSocket handshake, deny anonymous and forged-header requests and refuse disabled backend paths. Check that browser URLs never expose a raw port. Verify app and bridge reachability only within their intended boundaries. Use inert test inputs during the uncredentialed phase.
- Back out the service-specific inventory, bridge and stack overlay using the reviewed deployment packet. Preserve unrelated routers and existing stack state. The draft is complete when its offline gate passes. Runtime acceptance is separately recorded.
